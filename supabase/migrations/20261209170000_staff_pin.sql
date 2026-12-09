begin;

create schema laundrix_pin;
revoke all on schema laundrix_pin from public, anon, authenticated;

create table laundrix_pin.tills (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.businesses(id),
  label text not null check (char_length(label) between 1 and 80),
  secret_hash bytea not null unique,
  approved_by uuid not null references auth.users(id),
  approved_at timestamptz not null default now(),
  revoked_at timestamptz,
  failures integer not null default 0,
  window_started_at timestamptz
);

create table laundrix_pin.credentials (
  shop_id uuid not null references public.businesses(id),
  employee_id uuid not null references auth.users(id),
  fingerprint bytea,
  reset_hash bytea,
  reset_until timestamptz,
  failures integer not null default 0,
  window_started_at timestamptz,
  primary key (shop_id, employee_id)
);

create table laundrix_pin.reset_events (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.businesses(id),
  employee_id uuid not null references auth.users(id),
  author_id uuid not null references auth.users(id),
  requested_at timestamptz not null default now()
);

alter table laundrix_pin.tills enable row level security;
alter table laundrix_pin.credentials enable row level security;
alter table laundrix_pin.reset_events enable row level security;
revoke all on all tables in schema laundrix_pin from public, anon, authenticated;

-- The gateway validates the caller's Supabase access token before passing actor_id.
-- PIN fingerprints are HMACs scoped to shop and employee, with a gateway-only key.
create function public.laundrix_pin_manage(
  actor_id uuid, shop uuid, operation text, employee uuid default null,
  till_label text default null, till_id uuid default null, pin_fingerprint text default null
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  actor_role text;
  employee_role text;
  secret text;
  device_id uuid;
  records jsonb;
begin
  select m.staff_role into actor_role from public.business_members m
   where m.business_id = shop and m.user_id = actor_id and m.deactivated_at is null for share;
  if actor_role is null then raise insufficient_privilege; end if;

  if operation = 'approve_till' then
    if actor_role <> 'owner' then raise insufficient_privilege; end if;
    secret := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
    insert into laundrix_pin.tills (shop_id,label,secret_hash,approved_by)
      values (shop,btrim(till_label),sha256(convert_to(secret,'UTF8')),actor_id) returning id into device_id;
    return jsonb_build_object('till_id',device_id,'till_secret',secret);
  elsif operation = 'revoke_till' then
    if actor_role <> 'owner' then raise insufficient_privilege; end if;
    update laundrix_pin.tills t set revoked_at = now() where t.id = till_id and t.shop_id = shop and t.revoked_at is null;
    return jsonb_build_object('revoked',found);
  elsif operation = 'enroll' then
    if actor_role not in ('staff','manager') or employee is distinct from actor_id then raise insufficient_privilege; end if;
    if coalesce(pin_fingerprint,'') !~ '^[a-f0-9]{64}$' then raise invalid_parameter_value; end if;
    insert into laundrix_pin.credentials (shop_id,employee_id,fingerprint) values (shop,actor_id,decode(pin_fingerprint,'hex')) on conflict do nothing;
    return jsonb_build_object('enrolled',found);
  elsif operation = 'reset' then
    select m.staff_role into employee_role from public.business_members m
      where m.business_id = shop and m.user_id = employee and m.deactivated_at is null for share;
    if employee_role is null or employee_role not in ('staff','manager')
      or (actor_role <> 'owner' and (actor_role <> 'manager' or employee_role <> 'staff')) then
      raise insufficient_privilege;
    end if;
    secret := replace(gen_random_uuid()::text,'-','');
    insert into laundrix_pin.credentials (shop_id,employee_id,reset_hash,reset_until)
      values (shop,employee,sha256(convert_to(secret,'UTF8')),now()+interval '30 minutes')
      on conflict (shop_id,employee_id) do update set fingerprint=null,
        reset_hash=excluded.reset_hash,reset_until=excluded.reset_until,failures=0,window_started_at=null;
    insert into laundrix_pin.reset_events (shop_id,employee_id,author_id) values (shop,employee,actor_id);
    return jsonb_build_object('reset_code',secret);
  elsif operation = 'history' then
    if actor_role <> 'owner' then raise insufficient_privilege; end if;
    select coalesce(jsonb_agg(to_jsonb(e) order by e.requested_at desc),'[]'::jsonb) into records
      from (select r.employee_id,r.author_id,r.requested_at from laundrix_pin.reset_events r
            where r.shop_id=shop order by r.requested_at desc limit 50) e;
    return records;
  elsif operation = 'list_tills' then
    if actor_role <> 'owner' then raise insufficient_privilege; end if;
    select coalesce(jsonb_agg(to_jsonb(t) order by t.approved_at desc),'[]'::jsonb) into records
      from (select d.id,d.label,d.approved_at from laundrix_pin.tills d where d.shop_id=shop and d.revoked_at is null) t;
    return records;
  end if;
  raise invalid_parameter_value;
end;
$$;

create function public.laundrix_pin_on_till(
  shop uuid, till_id uuid, till_secret text, operation text, employee uuid default null,
  pin_fingerprint text default null, reset_code text default null
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  device laundrix_pin.tills%rowtype;
  account laundrix_pin.credentials%rowtype;
  employee_role text;
  claims jsonb;
  current_time_at_check timestamptz := clock_timestamp();
begin
  if coalesce(till_secret,'') !~ '^[a-f0-9]{64}$' then return null; end if;
  select * into device from laundrix_pin.tills t where t.id=till_id and t.shop_id=shop
    and t.revoked_at is null and t.secret_hash=sha256(convert_to(till_secret,'UTF8')) for update;
  if not found then return null; end if;

  if operation = 'employees' then
    select coalesce(jsonb_agg(jsonb_build_object('id',m.user_id,'name',coalesce(n.display_name,'Staff '||left(m.user_id::text,8))) order by n.display_name,m.user_id),'[]'::jsonb) into claims
    from public.business_members m
    join laundrix_pin.credentials c on c.shop_id=m.business_id and c.employee_id=m.user_id
    left join auth.users u on u.id=m.user_id
    left join lateral (
      select concat_ws(' ', e.first_name,e.last_name) as display_name from public.staff_enrollments e
      where e.business_id=m.business_id and e.employee_email=lower(u.email) and e.claimed_at is not null
      order by e.claimed_at desc limit 1
    ) n on true
    where m.business_id=shop and m.deactivated_at is null and m.staff_role in ('staff','manager')
      and (c.fingerprint is not null or c.reset_until>current_time_at_check);
    return claims;
  end if;

  if coalesce(pin_fingerprint,'') !~ '^[a-f0-9]{64}$' or operation not in ('verify','redeem') then return null; end if;
  if device.window_started_at is null or device.window_started_at + interval '15 minutes' <= current_time_at_check then
    device.failures := 0; device.window_started_at := current_time_at_check;
  end if;
  if device.failures >= 12 then return null; end if;
  select m.staff_role into employee_role from public.business_members m where m.business_id=shop
    and m.user_id=employee and m.deactivated_at is null for share;
  if employee_role in ('staff','manager') then
    select * into account from laundrix_pin.credentials c where c.shop_id=shop and c.employee_id=employee for update;
  end if;
  if account.employee_id is not null then
    if account.window_started_at is null or account.window_started_at + interval '15 minutes' <= current_time_at_check then
      account.failures := 0; account.window_started_at := current_time_at_check;
    end if;
    if account.failures < 5 then
      if operation='verify' and account.fingerprint=decode(pin_fingerprint,'hex') then
        update laundrix_pin.credentials c set failures=0,window_started_at=null where c.shop_id=shop and c.employee_id=employee;
        return jsonb_build_object('employee_id',account.employee_id);
      elsif operation='redeem' and coalesce(reset_code,'') ~ '^[a-f0-9]{32}$' and account.reset_until>current_time_at_check
        and account.reset_hash=sha256(convert_to(reset_code,'UTF8')) then
        update laundrix_pin.credentials c set fingerprint=decode(pin_fingerprint,'hex'),reset_hash=null,reset_until=null,
          failures=0,window_started_at=null where c.shop_id=shop and c.employee_id=employee;
        return jsonb_build_object('reset',true);
      end if;
      update laundrix_pin.credentials c set failures=account.failures+1,window_started_at=account.window_started_at
        where c.shop_id=shop and c.employee_id=employee;
    end if;
  end if;
  update laundrix_pin.tills t set failures=device.failures+1,window_started_at=device.window_started_at where t.id=device.id;
  return null;
end;
$$;

revoke all on function public.laundrix_pin_manage(uuid,uuid,text,uuid,text,uuid,text), public.laundrix_pin_on_till(uuid,uuid,text,text,uuid,text,text) from public, anon, authenticated;
grant execute on function public.laundrix_pin_manage(uuid,uuid,text,uuid,text,uuid,text), public.laundrix_pin_on_till(uuid,uuid,text,text,uuid,text,text) to service_role;
commit;
