import { createClient } from 'npm:@supabase/supabase-js@2';

const url = Deno.env.get('SUPABASE_URL')!;
const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
const encoder = new TextEncoder();
const auth = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false };
const db = createClient(url, serviceKey, { auth });
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const allowedOrigins = new Set(['https://laundrix.co.za', 'https://www.laundrix.co.za']);
const management = new Set(['approve_till', 'revoke_till', 'list_tills', 'enroll', 'reset', 'history', 'register_staff', 'registration_notices']);
const tillActions = new Set(['employees', 'verify', 'redeem']);

async function fingerprint(shop: string, employee: string, pin: string) {
  const pepper = Deno.env.get('LAUNDRIX_PIN_PEPPER');
  if (!pepper || pepper.length < 64) throw new Error('PIN secret missing');
  const key = await crypto.subtle.importKey('raw', encoder.encode(pepper), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const bytes = await crypto.subtle.sign('HMAC', key, encoder.encode(JSON.stringify([shop, employee, pin])));
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
}

Deno.serve(async request => {
  const origin = request.headers.get('Origin') ?? '';
  const headers = new Headers({ 'Cache-Control': 'no-store', 'Content-Type': 'application/json', 'Vary': 'Origin' });
  const send = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers });
  if (!allowedOrigins.has(origin)) return send(403, { error: 'This website cannot use staff PINs.' });
  headers.set('Access-Control-Allow-Origin', origin);
  headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
  headers.set('Access-Control-Allow-Headers', 'authorization, apikey, content-type');
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
  if (request.method !== 'POST') return send(405, { error: 'Use POST.' });

  try {
    const input = await request.json();
    if (!input || typeof input !== 'object') return send(400, { error: 'Invalid request.' });
    const { operation, shop, tillId, tillSecret, employee, pin, resetCode, label } = input;
    if (typeof shop !== 'string' || !uuid.test(shop)) return send(400, { error: 'Choose a valid shop.' });
    const hasEmployee = typeof employee === 'string' && uuid.test(employee);
    const hasTill = typeof tillId === 'string' && uuid.test(tillId);
    const validPin = typeof pin === 'string' && /^[0-9]{6}$/.test(pin);

    if (management.has(operation)) {
      const token = request.headers.get('Authorization')?.match(/^Bearer (\S+)$/i)?.[1];
      if (!token) return send(401, { error: 'Sign in with your Laundrix account.' });
      const { data: { user }, error: authError } = await db.auth.getUser(token);
      if (authError || !user?.email_confirmed_at) return send(401, { error: 'Sign in with a verified Laundrix account.' });
      if ((operation === 'reset' && !hasEmployee) || (operation === 'revoke_till' && !hasTill)
        || (operation === 'enroll' && !validPin)
        || (operation === 'approve_till' && (typeof label !== 'string' || label.trim().length < 1 || label.trim().length > 80))) {
        return send(400, { error: 'Check the staff PIN details.' });
      }
      if (operation === 'register_staff' || operation === 'registration_notices') {
        const { firstName, lastName } = input;
        if (operation === 'register_staff' && ![firstName,lastName].every(name =>
          typeof name === 'string' && name.trim().length > 0 && name.trim().length <= 80)) {
          return send(400, { error: 'Enter the employee’s first name and surname.' });
        }
        const result = operation === 'register_staff'
          ? await db.rpc('laundrix_pin_register_staff', { actor:user.id, shop, given_name:firstName.trim(), family_name:lastName.trim() })
          : await db.rpc('laundrix_pin_registration_notices', { actor:user.id, shop });
        return result.error
          ? send(result.error.code === '42501' ? 403 : 409, { error: 'Could not complete the staff registration request.' })
          : send(200, result.data);
      }
      const { data, error } = await db.rpc('laundrix_pin_manage', {
        actor_id: user.id, shop, operation,
        employee: operation === 'enroll' ? user.id : hasEmployee ? employee : null,
        till_label: operation === 'approve_till' ? label.trim() : null,
        till_id: hasTill ? tillId : null,
        pin_fingerprint: operation === 'enroll' ? await fingerprint(shop, user.id, pin) : null,
      });
      return error ? send(error.code === '42501' ? 403 : 409, { error: 'Could not apply this staff PIN change.' }) : send(200, data);
    }

    if (!tillActions.has(operation) || !hasTill || typeof tillSecret !== 'string' || !/^[a-f0-9]{64}$/.test(tillSecret)
      || (operation !== 'employees' && (!hasEmployee || !validPin))) {
      return send(400, { error: 'Invalid staff PIN request.' });
    }
    const denied = { error: 'Could not verify these details. Check the approved till, PIN or reset code, and try again later.' };
    const { data: result, error } = await db.rpc('laundrix_pin_on_till', {
      shop, till_id: tillId, till_secret: tillSecret, operation,
      employee: hasEmployee ? employee : null,
      pin_fingerprint: operation !== 'employees' ? await fingerprint(shop, employee, pin) : null,
      reset_code: typeof resetCode === 'string' && /^[a-f0-9]{32}$/.test(resetCode) ? resetCode : null,
    });
    if (error || !result) return send(403, denied);
    if (operation !== 'verify') return send(200, result);

    // Hold session issuance until the PIN session can be limited to its approved shop in RLS.
    return send(503, { error: 'Staff PIN session issuance is not enabled.' });
  } catch {
    return send(500, { error: 'Staff PIN service is unavailable.' });
  }
});
