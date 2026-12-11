begin;

create table laundrix_pin.staff_setup (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.businesses(id),
  registered_by uuid not null references auth.users(id),
  first_name text not null check (char_length(first_name) between 1 and 80),
  last_name text not null check (char_length(last_name) between 1 and 80),
  setup_hash bytea not null unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '24 hours',
  employee_id uuid unique references auth.users(id),
  claimed_at timestamptz
);
alter table laundrix_pin.staff_setup enable row level security;
revoke all on laundrix_pin.staff_setup from public, anon, authenticated;

create function public.laundrix_pin_register_staff(actor uuid, shop uuid, given_name text, family_name text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  code text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
  enrollment laundrix_pin.staff_setup%rowtype;
begin
  perform 1 from public.business_members m where m.business_id = shop and m.user_id = actor
    and m.deactivated_at is null and m.staff_role in ('owner','manager') for share;
  if not found then raise insufficient_privilege; end if;
  if coalesce(char_length(btrim(given_name)),0) not between 1 and 80
     or coalesce(char_length(btrim(family_name)),0) not between 1 and 80 then
    raise invalid_parameter_value;
  end if;
  insert into laundrix_pin.staff_setup (shop_id,registered_by,first_name,last_name,setup_hash)
  values (shop,actor,btrim(given_name),btrim(family_name),sha256(convert_to(code,'UTF8')))
  returning * into enrollment;
  return jsonb_build_object('setup_code',code,'expires_at',enrollment.expires_at);
end;
$$;

-- The gateway first calls this with no employee ID. It provisions the returned
-- internal identity server-side, then calls again with the provisioned ID and PIN HMAC.
-- An internal identity has no employee mailbox or self-service email recovery.
create function public.laundrix_pin_staff_setup(shop uuid, till uuid, till_secret text, setup_code text,
  employee uuid default null, pin_fingerprint text default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  enrollment laundrix_pin.staff_setup%rowtype;
  internal_email text;
begin
  if coalesce(till_secret,'') !~ '^[a-f0-9]{64}$' or coalesce(setup_code,'') !~ '^[a-f0-9]{64}$' then return null; end if;
  perform 1 from laundrix_pin.tills t where t.id=till and t.shop_id=shop and t.revoked_at is null
    and t.secret_hash=sha256(convert_to(till_secret,'UTF8')) for share;
  if not found then return null; end if;
  select * into enrollment from laundrix_pin.staff_setup s where s.shop_id=shop
    and s.setup_hash=sha256(convert_to(setup_code,'UTF8')) and s.claimed_at is null and s.expires_at>clock_timestamp() for update;
  if not found then return null; end if;
  perform 1 from public.business_members m where m.business_id=shop and m.user_id=enrollment.registered_by
    and m.staff_role in ('manager','owner') and m.deactivated_at is null for share;
  if not found then return null; end if;
  internal_email := 'staff-'||enrollment.id::text||'@staff.laundrix.invalid';
  if employee is null then return jsonb_build_object('internal_email',internal_email); end if;
  if coalesce(pin_fingerprint,'') !~ '^[a-f0-9]{64}$' then return null; end if;
  perform 1 from auth.users u where u.id=employee and lower(u.email)=internal_email for share;
  if not found or exists(select 1 from public.business_members m where m.user_id=employee) then return null; end if;
  insert into public.business_members(business_id,user_id,staff_role) values (shop,employee,'staff');
  insert into laundrix_pin.credentials (shop_id,employee_id,fingerprint) values (shop,employee,decode(pin_fingerprint,'hex'));
  update laundrix_pin.staff_setup s set employee_id=employee,claimed_at=now() where s.id=enrollment.id;
  return jsonb_build_object('claimed',true);
end;
$$;

create function public.laundrix_pin_registration_notices(actor uuid, shop uuid)
returns table(employee_name text, registered_by uuid, registered_at timestamptz, setup_status text)
language sql stable security definer set search_path = '' as $$
  select concat_ws(' ',s.first_name,s.last_name),s.registered_by,s.created_at,
    case when s.claimed_at is not null then 'Setup complete' when s.expires_at <= now() then 'Code expired' else 'Awaiting setup' end
  from laundrix_pin.staff_setup s where s.shop_id=shop
    and exists(select 1 from public.business_members m where m.business_id=shop and m.user_id=actor
      and m.staff_role='owner' and m.deactivated_at is null)
  order by s.created_at desc limit 50;
$$;

revoke all on function public.laundrix_pin_register_staff(uuid,uuid,text,text), public.laundrix_pin_staff_setup(uuid,uuid,text,text,uuid,text), public.laundrix_pin_registration_notices(uuid,uuid) from public,anon,authenticated;
grant execute on function public.laundrix_pin_register_staff(uuid,uuid,text,text), public.laundrix_pin_staff_setup(uuid,uuid,text,text,uuid,text), public.laundrix_pin_registration_notices(uuid,uuid) to service_role;
commit;
