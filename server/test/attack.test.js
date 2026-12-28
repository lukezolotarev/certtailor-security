/* Attacks the server the way docs/launch-checklist.md describes, using the real server code and a throwaway
   database. Stripe and the email provider are stand-ins, so nothing leaves this computer.
     node --test test/attack.test.js                             in Node
     $env:RUNTIME='cloudflare'; node --test test/attack.test.js  in Cloudflare's own runtime and database */
import test, { after, before } from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import worker from '../src/index.js';
import { openDB, schema } from '../dev/local.js';

const SITE = 'https://certtailor.test', WEBHOOK_KEY = 'whsec_' + randomBytes(16).toString('hex');
const base = { SITE, LIVE: 'no', TESTERS: '*', EXAMS: 'secplus,cissp,aplus-core1,aplus-core2', HASH_KEY: randomBytes(32).toString('hex'), STRIPE_SECRET_KEY: 'sk_test_local', STRIPE_WEBHOOK_SECRET: WEBHOOK_KEY,
  EMAIL_API_KEY: 'local', EMAIL_FROM: 'CertTailor <codes@certtailor.test>', STRIPE_PRICE_MONTHLY: 'price_m', STRIPE_PRICE_YEARLY: 'price_y', STRIPE_PRICE_SINGLE: 'price_s', STRIPE_PRICE_BUNDLE: 'price_b' };
const CF = process.env.RUNTIME === 'cloudflare' && await import('miniflare');
let mf, db, inbox = {}, stripeCalls = [], mails = [], mailDown = false /* true, or the one address that fails */, stripeDown = false, hang = '', recent = [] /* what Stripe lists as finished checkouts */, sessions = new Map(), charges = new Map(), subStates = new Map() /* what Stripe itself says about a subscription, or 'gone' */;
const answer = (status, body) => ({ status, body });

const outside = (url, text, method, idem) => {
  const u = new URL(url);
  if (u.host === 'api.resend.com') { const m = JSON.parse(text); const c = m.text.match(/^Your sign-in code is (\d{8})$/m); if (c) inbox[m.to[0]] = c[1]; else mails.push({ to: m.to[0], subject: m.subject, text: m.text }); return mailDown === true || mailDown === m.to[0] ? answer(500, {}) : answer(200, { id: 'x' }); }
  if (u.host === 'challenges.cloudflare.com') return answer(200, { success: new URLSearchParams(text).get('response') === 'person', hostname: 'certtailor.test' });
  if (u.host === 'api.stripe.com') {
    const f = Object.fromEntries(new URLSearchParams(text)); stripeCalls.push({ path: u.pathname, f, method, idem });
    if (stripeDown) return answer(500, {});
    if (method === 'GET' && u.pathname === '/v1/checkout/sessions') return answer(200, { data: recent });
    if (u.pathname.endsWith('/customers')) return answer(200, { id: 'cus_' + f['metadata[user_id]'] });
    const [, kind, id, act] = u.pathname.match(/^\/v1\/(checkout\/sessions|subscriptions|charges)\/([^/]+)(\/expire)?$/) || [];
    if (kind === 'subscriptions') {
      const s = subStates.get(id);
      if (s === 'gone') return answer(404, { error: { code: 'resource_missing' } });
      return s?.status === 'canceled' && method === 'DELETE' ? answer(400, { error: { code: 'some_other_code' } }) : answer(200, { id, ...s });
    }
    if (kind === 'charges') return answer(200, charges.get(id));
    if (kind) { const s = sessions.get(id); if (act && s.status !== 'open') return answer(400, { error: { code: 'resource_invalid_state' } }); if (act) s.status = 'expired'; return answer(200, s); }
    const s = { id: 'cs_' + randomUUID(), status: 'open', owner: f['metadata[user_id]'], url: 'https://checkout.stripe.com/c/x' }; sessions.set(s.id, s); return answer(200, s);
  }
  throw new Error('blocked: ' + url);
};
const start = (bindings) => new CF.Miniflare(CF.convertV4MiniflareOptions({ modules: true, scriptPath: fileURLToPath(new URL('../src/index.js', import.meta.url)), compatibilityDate: '2026-06-01',
  d1Databases: ['DB'], bindings, serviceBindings: { ASSETS: () => new CF.Response('page') }, outboundService: async (req) => { const a = outside(req.url, await req.text(), req.method, req.headers.get('Idempotency-Key')); return CF.Response.json(a.body, { status: a.status }); } }));
if (!CF) globalThis.fetch = async (url, init) => {
  if (hang && new URL(url).hostname === hang) return new Promise((_, no) => init.signal.addEventListener('abort', () => no(init.signal.reason))); // Never answers.
  const a = outside(url, String(init.body ?? ''), init.method, init.headers?.['Idempotency-Key']); return Response.json(a.body, { status: a.status });
};
const ask = async (path, init, env) => {
  if (!CF) return worker.fetch(new Request(SITE + path, init), { ...base, DB: db, ASSETS: { fetch: () => new Response('page') }, ...env });
  if (!env) return mf.dispatchFetch(SITE + path, init);
  const one = start({ ...base, ...env });
  try { return await one.dispatchFetch(SITE + path, init); } finally { await one.dispose(); }
};

before(async () => {
  if (CF) {
    mf = start(base); db = await mf.getD1Database('DB');
    const sql = schema().replace(/--.*$/gm, '');
    await db.batch(sql.split(';').map((x) => x.trim()).filter(Boolean).map((x) => db.prepare(x)));
  } else db = openDB();
  for (const e of ['secplus', 'cissp', 'ceh', 'aplus-core1', 'aplus-core2']) await db.prepare('INSERT INTO banks VALUES (?, 0, ?)').bind(e, JSON.stringify([[e + '-q1', 0, 'Secret question', ['a', 'b', 'c', 'd'], 1, 'why']])).run();
});
after(() => mf?.dispose());

let ip = 0;
async function call(method, path, { body, cookie, headers = {}, raw } = {}) {
  const r = await ask(path, { method, headers: { Origin: SITE, 'CF-Connecting-IP': '10.0.' + (ip >> 8) + '.' + (ip++ & 255), ...(body !== undefined || raw !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(cookie ? { Cookie: cookie } : {}), ...headers }, body: raw ?? (body === undefined ? undefined : JSON.stringify(body)) });
  const text = await r.text(); let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: r.status, data, headers: r.headers };
}
const asked = (r) => (r.headers.get('Set-Cookie') || '').split(';')[0];
async function signIn(email) {
  const s = await call('POST', '/api/login/start', { body: { email } }); assert.equal(s.status, 200);
  const r = await call('POST', '/api/login/finish', { cookie: asked(s), body: { email, code: inbox[email] } });
  assert.equal(r.status, 200);
  const set = r.headers.get('Set-Cookie');
  const id = (await db.prepare('SELECT id FROM users WHERE email = ?').bind(email).first()).id;
  return { email, id, set, cookie: set.split(';')[0] };
}
const newUser = () => signIn(randomUUID() + '@example.com');
const secs = () => Math.floor(Date.now() / 1000);
function hook(event, { key = WEBHOOK_KEY, at = secs(), sign } = {}) {
  const raw = JSON.stringify(event);
  return call('POST', '/api/stripe/webhook', { raw, headers: { Origin: '', 'Stripe-Signature': sign ?? `t=${at},v1=${createHmac('sha256', key).update(at + '.' + raw).digest('hex')}` } });
}
const paid = (user, exam = 'secplus', extra = {}) => ({ id: 'evt_' + randomUUID(), type: 'checkout.session.completed', livemode: false, created: secs(),
  data: { object: { id: 'cs_' + randomUUID(), mode: 'payment', payment_status: 'paid', payment_intent: 'pi_' + randomUUID(), metadata: { user_id: user.id, exam, plan: 'single' }, ...extra } } });
const sub = (user, id, type, status, created = secs(), ends = secs() + 30 * 86400) => ({ id: 'evt_' + randomUUID(), type: 'customer.subscription.' + type, livemode: false, created,
  data: { object: { id, status, items: { data: [{ current_period_end: ends }] }, metadata: { user_id: user.id, plan: 'monthly' } } } });
const bank = async (u, exam = 'secplus') => (await call('GET', '/api/bank/' + exam, { cookie: u?.cookie })).status;

test('1. admin and unknown addresses do not exist', async () => {
  for (const p of ['/api/admin', '/api/users', '/api/bank/../users', '/api/bank/', '/api/audit_log', '/api/.env']) assert.equal((await call('GET', p)).status, 404, p);
});
test('2. one customer cannot open or change another customer', async () => {
  const a = await newUser(), b = await newUser();
  assert.equal((await hook(paid(a))).status, 200);
  assert.equal(await bank(a), 200);
  assert.equal(await bank(b), 403);
  assert.equal((await call('GET', '/api/me?user_id=' + a.id, { cookie: b.cookie })).data.email, b.email);
  assert.equal((await call('POST', '/api/account/delete', { cookie: b.cookie, body: { confirm: a.email, user_id: a.id } })).status, 400);
  assert.equal(await bank(a), 200);
});
test('questions stay locked without a purchase, and only for exams on sale', async () => {
  const u = await newUser();
  assert.equal(await bank(null), 401);
  assert.equal(await bank(u), 403);
  await hook(paid(u));
  assert.equal(await bank(u, 'cissp'), 403);
  await hook(sub(u, 'sub_' + randomUUID(), 'created', 'active'));
  assert.equal(await bank(u, 'cissp'), 200);
  assert.equal(await bank(u, 'ceh'), 404);
});
test('4 and 5. price and quantity from the browser are ignored', async () => {
  const u = await newUser(); stripeCalls = [];
  const r = await call('POST', '/api/checkout', { cookie: u.cookie, body: { plan: 'single', exam: 'cissp', price: 1, amount: 1, quantity: -1, user_id: 'x', discounts: [{ coupon: 'free' }], coupon: 'free' } });
  assert.equal(r.status, 200);
  const f = stripeCalls.find((c) => c.path.endsWith('/checkout/sessions')).f;
  assert.equal(f['line_items[0][price]'], 'price_s'); assert.equal(f['line_items[0][quantity]'], '1'); assert.equal(f.allow_promotion_codes, 'true'); assert.ok(!Object.keys(f).some((k) => /^discounts/.test(k)), 'the browser cannot name a discount'); assert.equal(f['metadata[user_id]'], u.id);
  assert.ok(!Object.keys(f).some((k) => /amount/.test(k)));
  for (const body of [{ plan: 'free' }, { plan: '__proto__' }, { plan: 'constructor' }, { plan: ['monthly'] }, { plan: 'single', exam: 'ceh' }, { plan: 'single', exam: 'all' }, { plan: 'single' }, []])
    assert.equal((await call('POST', '/api/checkout', { cookie: u.cookie, body })).status, 400, JSON.stringify(body));
});
test('6. fake payments are refused', async () => {
  const u = await newUser(), e = paid(u);
  assert.equal((await hook(e, { key: 'whsec_wrong' })).status, 400);
  assert.equal((await hook(e, { sign: '' })).status, 400);
  assert.equal((await hook(e, { sign: `t=${secs()},v1=` })).status, 400);
  assert.equal((await hook(e, { at: secs() - 3600 })).status, 400);
  assert.equal((await hook({ ...e, livemode: true })).status, 400);
  assert.equal((await hook(paid(u, 'secplus', { payment_status: 'unpaid' }))).status, 200);
  await hook(paid(u, 'all')); await hook(paid(u, 'ceh'));
  assert.equal(await bank(u), 403);
  assert.equal((await call('GET', '/api/me?paid=1', { cookie: u.cookie })).data.access.length, 0);
});
test('7. one payment sent 100 times counts once', async () => {
  const u = await newUser(), e = paid(u);
  const rs = await Promise.all(Array.from({ length: 100 }, () => hook(e)));
  assert.ok(rs.every((r) => r.status === 200));
  assert.equal(rs.filter((r) => !r.data.repeat).length, 1);
  assert.equal((await db.prepare('SELECT COUNT(*) n FROM access WHERE user_id = ?').bind(u.id).first()).n, 1);
});
test('refunds and disputes end access, and an old event cannot bring it back', async () => {
  for (const type of ['charge.refunded', 'charge.dispute.created']) {
    const u = await newUser(), e = paid(u); e.created -= 100;
    await hook(e); assert.equal(await bank(u), 200);
    await hook({ id: 'evt_' + randomUUID(), type, livemode: false, created: secs(), data: { object: { refunded: true, payment_intent: e.data.object.payment_intent } } });
    assert.equal(await bank(u), 403);
    await hook({ ...e, id: 'evt_' + randomUUID() });
    assert.equal(await bank(u), 403);
  }
});
test('subscriptions end when unpaid, canceled or past their date', async () => {
  const u = await newUser(), id = 'sub_' + randomUUID(), t = secs();
  await hook(sub(u, id, 'created', 'incomplete', t - 50)); assert.equal(await bank(u), 403);
  await hook(sub(u, id, 'updated', 'active', t - 40)); assert.equal(await bank(u), 200);
  await hook(sub(u, id, 'updated', 'unpaid', t - 30)); assert.equal(await bank(u), 403);
  await hook(sub(u, id, 'updated', 'active', t - 35)); assert.equal(await bank(u), 403, 'late event must not reopen access');
  await hook(sub(u, id, 'updated', 'active', t - 20)); assert.equal(await bank(u), 200);
  await hook(sub(u, id, 'deleted', 'canceled', t - 10)); assert.equal(await bank(u), 403);
  await hook(sub(u, id, 'updated', 'active', t, t - 3 * 86400)); assert.equal(await bank(u), 403);
});
test('a late created event in the same second cannot lock out a paying customer', async () => {
  const u = await newUser(), id = 'sub_' + randomUUID(), t = secs();
  await hook(sub(u, id, 'updated', 'active', t)); await hook(sub(u, id, 'created', 'incomplete', t)); assert.equal(await bank(u), 200);
  await hook(sub(u, id, 'deleted', 'canceled', t)); assert.equal(await bank(u), 403);
  await hook(sub(u, id, 'created', 'active', t)); assert.equal(await bank(u), 403);
});
test('a whole IPv6 block counts as one address', async () => {
  const go = (i, net) => call('POST', '/api/login/start', { body: { email: randomUUID() + '@example.com' }, headers: { 'CF-Connecting-IP': net + i.toString(16) } });
  for (let i = 1; i <= 30; i++) assert.equal((await go(i, '2001:db8:0:7::')).status, 200);
  assert.equal((await go(999, '2001:db8:0:7:aaaa:bbbb:cccc:')).status, 429);
  assert.equal((await go(1, '2001:db8:0:8::')).status, 200);
});
test('five devices at a time, and the oldest is signed out', async () => {
  const first = await newUser(), all = [first];
  for (let i = 0; i < 4; i++) { await db.prepare('UPDATE sessions SET created_at = created_at - 60 WHERE user_id = ?').bind(first.id).run(); all.push(await signIn(first.email)); }
  const inside = async (x) => (await call('GET', '/api/me', { cookie: x.cookie })).data.signedIn;
  assert.equal(await inside(first), true);
  await db.prepare('DELETE FROM rate_limits').run(); await db.prepare('UPDATE sessions SET created_at = created_at - 60 WHERE user_id = ?').bind(first.id).run();
  const sixth = await signIn(first.email);
  assert.deepEqual([await inside(first), await inside(all[1]), await inside(sixth)], [false, true, true]);
});
test('8. extra fields at sign-up do nothing', async () => {
  const email = randomUUID() + '@example.com';
  const s = await call('POST', '/api/login/start', { body: { email, role: 'admin', admin: true } });
  const r = await call('POST', '/api/login/finish', { cookie: asked(s), body: { email, code: inbox[email], role: 'admin', access: 'all' } });
  const me = await call('GET', '/api/me', { cookie: r.headers.get('Set-Cookie').split(';')[0] });
  assert.deepEqual(me.data, { signedIn: true, email, access: [], canManageBilling: false, canCancel: false, news: false });
});
test('9. sign-in codes cannot be guessed, reused, used late or used in another browser', async () => {
  const email = randomUUID() + '@example.com', start = async () => asked(await call('POST', '/api/login/start', { body: { email } })), finish = (cookie, code) => call('POST', '/api/login/finish', { cookie, body: { email, code } });
  const c1 = await start(), good = inbox[email], bad = good === '00000000' ? '11111111' : '00000000';
  assert.match(c1, /^__Host-login=[0-9a-f]{64}$/);
  assert.equal((await finish(undefined, good)).status, 401, 'a stolen code is useless without the browser that asked');
  const guesses = await Promise.all(Array.from({ length: 30 }, () => finish(c1, bad)));
  assert.ok(guesses.every((g) => g.status === 401));
  assert.equal((await finish(c1, good)).status, 401, 'locked after 5 tries, even with the right code');
  const c2 = await start(), fresh = inbox[email];
  assert.equal((await finish(c1, fresh)).status, 401);
  const race = await Promise.all(Array.from({ length: 4 }, () => finish(c2, fresh)));
  assert.equal(race.filter((r) => r.status === 200).length, 1, 'a code works once');
  const c3 = await start(); await db.prepare('UPDATE login_codes SET expires_at = ? WHERE email = ?').bind(secs() - 1, email).run();
  assert.equal((await finish(c3, inbox[email])).status, 401);
});
test('a stranger who knows an email address cannot keep its owner out', async () => {
  const email = randomUUID() + '@example.com', from = { 'CF-Connecting-IP': '198.51.100.7' };
  const mine = asked(await call('POST', '/api/login/start', { body: { email } })), code = inbox[email], bad = code === '00000000' ? '11111111' : '00000000';
  const theirs = []; for (let i = 0; i < 8; i++) theirs.push(await call('POST', '/api/login/start', { body: { email }, headers: from }));
  assert.equal(theirs.filter((r) => r.status === 200).length, 5, 'one address gets 5 codes an hour for one person');
  for (let i = 0; i < 6; i++) await call('POST', '/api/login/finish', { cookie: asked(theirs[0]), body: { email, code: bad }, headers: from });
  assert.equal((await call('POST', '/api/login/finish', { cookie: mine, body: { email, code } })).status, 200);
});
test('one network, or name+1 and name+2, cannot be used to send endless emails', async () => {
  const name = randomUUID(); let sent = 0;
  for (let i = 0; i < 30; i++) if ((await call('POST', '/api/login/start', { body: { email: `${name}+${i}@example.com` } })).status === 200) sent++;
  assert.equal(sent, 20);
  sent = 0; for (let i = 0; i < 80; i++) if ((await call('POST', '/api/login/start', { body: { email: randomUUID() + '@example.com' }, headers: { 'CF-Connecting-IP': `2001:db9:1:${i.toString(16)}::1` } })).status === 200) sent++;
  assert.equal(sent, 60, 'one network can never use up the 100 emails a day');
  const g = randomUUID().replaceAll('-', '').slice(0, 14), headers = { 'CF-Connecting-IP': '198.51.100.61' };
  sent = 0; for (let i = 1; i < 13; i++) if ((await call('POST', '/api/login/start', { body: { email: g.slice(0, i) + '.' + g.slice(i) + (i % 2 ? '@gmail.com' : '+x@googlemail.com') }, headers })).status === 200) sent++;
  assert.equal(sent, 5, 'dots in a Gmail address lead to the same inbox');
  assert.equal((await call('POST', '/api/login/start', { body: { email: g + '@example.com' }, headers })).status, 200);
});
test('the human check stops scripts, and going live without it is impossible', { skip: !!CF }, async () => {
  const env = { TURNSTILE_SECRET: 'x', TURNSTILE_SITE_KEY: 'k' }, go = (human) => ask('/api/login/start', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', 'CF-Connecting-IP': randomUUID() }, body: JSON.stringify({ email: randomUUID() + '@example.com', human }) }, env);
  for (const bad of [undefined, '', 'robot', { a: 1 }, 'x'.repeat(3000)]) assert.equal((await go(bad)).status, 403);
  assert.equal((await go('person')).status, 200);
  assert.equal((await (await ask('/api/me', {}, env)).json()).humanKey, 'k');
  assert.equal((await ask('/api/me', {}, { LIVE: 'yes', STRIPE_SECRET_KEY: 'sk_live_x' })).status, 500);
  assert.equal((await ask('/api/me', {}, { LIVE: 'yes', STRIPE_SECRET_KEY: 'sk_live_x', ...env })).status, 200);
});
test('tries without the human check do not lock out other people on the same network', { skip: !!CF }, async () => {
  const env = { TURNSTILE_SECRET: 'x', TURNSTILE_SITE_KEY: 'k' }, go = (email, human) => ask('/api/login/start', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.77' }, body: JSON.stringify({ email, human }) }, env);
  const me = randomUUID() + '@example.com';
  for (let i = 0; i < 150; i++) assert.equal((await go(me)).status, 403);
  assert.equal((await go(me, 'person')).status, 200); assert.equal((await go(randomUUID() + '@example.com', 'person')).status, 200);
});
test('a sign-in ends after two weeks without use, and after 30 days in any case', async () => {
  const u = await newUser(), row = () => db.prepare('SELECT created_at, expires_at FROM sessions WHERE user_id = ?').bind(u.id).first();
  const inn = async () => (await call('GET', '/api/me', { cookie: u.cookie })).data.signedIn, t = secs();
  assert.ok(Math.abs((await row()).expires_at - t - 14 * 86400) < 5);
  await db.prepare('UPDATE sessions SET created_at = ?, expires_at = ? WHERE user_id = ?').bind(t - 10 * 86400, t + 4 * 86400, u.id).run();
  assert.equal(await inn(), true); assert.ok(Math.abs((await row()).expires_at - t - 14 * 86400) < 5, 'using the site keeps the sign-in alive');
  await db.prepare('UPDATE sessions SET created_at = ?, expires_at = ? WHERE user_id = ?').bind(t - 28 * 86400, t + 60, u.id).run();
  assert.equal(await inn(), true); assert.ok(Math.abs((await row()).expires_at - t - 2 * 86400) < 5, 'but never past 30 days');
  await db.prepare('UPDATE sessions SET expires_at = ? WHERE user_id = ?').bind(t - 1, u.id).run(); assert.equal(await inn(), false);
});
test('look-alike and invisible characters in an email address are refused', async () => {
  for (const email of ['\u0430dmin@example.com', 'a\u200bb@example.com', 'a\u0000b@example.com', 'a\u007fb@example.com']) assert.equal((await call('POST', '/api/login/start', { body: { email } })).status, 400, JSON.stringify(email));
});
test('an unsigned webhook is dropped before its body is read', { skip: !!CF }, async () => {
  for (const sig of ['', 't=1,v1=' + 'a'.repeat(64), `t=${secs()}`, `t=${secs()}` + ',v1=a'.repeat(50)]) {
    let read = false;
    const req = { method: 'POST', url: SITE + '/api/stripe/webhook', headers: new Headers({ 'Stripe-Signature': sig }), get body() { read = true; return null; } };
    assert.equal((await worker.fetch(req, { ...base, DB: db })).status, 400); assert.equal(read, false, sig);
  }
});
test('the server refuses to run as an open test site or with a wrong webhook secret', { skip: !!CF }, async () => {
  const me = async (env) => (await ask('/api/me', {}, env)).status, SITE_ = 'https://certtailor.com';
  assert.equal(await me({ SITE: SITE_ }), 500); assert.equal(await me({ SITE: SITE_, TESTERS: 'owner@example.com' }), 200);
  assert.equal(await me({ STRIPE_WEBHOOK_SECRET: 'sk_test_pasted_in_the_wrong_box' }), 500);
});
test('a payment notice that could not be emailed is sent later, once', { skip: !!CF }, async () => {
  const env = { ...base, DB: db, SUPPORT_EMAIL: 'owner@certtailor.test' }, raw = JSON.stringify(sub({ id: randomUUID() }, 'sub_' + randomUUID(), 'created', 'active')), at = secs();
  const told = () => mails.filter((m) => m.to === 'owner@certtailor.test' && /Refund a payment/.test(m.subject)).length;
  mails = []; mailDown = true;
  const r = await ask('/api/stripe/webhook', { method: 'POST', headers: { 'Stripe-Signature': `t=${at},v1=${createHmac('sha256', WEBHOOK_KEY).update(at + '.' + raw).digest('hex')}` }, body: raw }, env);
  assert.equal(r.status, 200); mailDown = false; mails = [];
  await worker.scheduled({}, env); assert.equal(told(), 1);
  await worker.scheduled({}, env); assert.equal(told(), 1);
});
test('junk codes write nothing and lock nobody out, and blocked guesses write nothing', async () => {
  const headers = { 'CF-Connecting-IP': '203.0.113.50' }, email = randomUUID() + '@example.com';
  const mine = asked(await call('POST', '/api/login/start', { body: { email }, headers })), code = inbox[email], bad = code === '00000000' ? '11111111' : '00000000';
  const finish = async (c, cookie) => (await call('POST', '/api/login/finish', { cookie, body: { email, code: c }, headers })).status;
  const saved = async () => JSON.stringify([(await db.prepare('SELECT * FROM rate_limits ORDER BY key').all()).results, (await db.prepare('SELECT * FROM login_codes ORDER BY id').all()).results]);
  const before = await saved();
  for (let i = 0; i < 84; i++) assert.deepEqual([await finish(bad), await finish(bad, '__Host-login=' + 'a'.repeat(64)), await finish('1', mine)], [401, 401, 401]);
  assert.equal(await saved(), before, 'nothing was guessed, so nothing is counted');
  const wrong = async () => (await db.prepare("SELECT SUM(hits) n FROM rate_limits WHERE key LIKE 'finish-ip:%'").first()).n || 0, n = await wrong();
  const day = async () => (await db.prepare("SELECT hits FROM rate_limits WHERE key = 'wrong-day'").first())?.hits || 0, d = await day();
  assert.equal(await finish(bad, mine), 401); assert.equal(await wrong(), n + 1, 'a real guess counts'); assert.equal(await day(), d + 1, 'and is in the count the owner is warned about');
  await db.prepare("UPDATE rate_limits SET hits = 200 WHERE key LIKE 'finish-ip:%'").run(); const full = await wrong();
  assert.equal(await finish(bad, mine), 429); assert.equal(await wrong(), full);
  assert.equal(await finish(code, mine), 200, 'the right code always works');
  assert.ok(!JSON.stringify((await db.prepare('SELECT key FROM rate_limits').all()).results).includes('203.0.113.50'), 'network addresses are stored only as hashes');
  await db.prepare("DELETE FROM rate_limits WHERE key LIKE 'finish-ip:%'").run();
});
test('one address cannot flood the sign-in page', async () => {
  const headers = { 'CF-Connecting-IP': '203.0.113.9' };
  const rs = await Promise.all(Array.from({ length: 120 }, (_, i) => call('POST', '/api/login/start', { body: { email: `flood${i}@example.com` }, headers })));
  assert.equal(rs.filter((r) => r.status === 200).length, 30);
  assert.ok(rs.some((r) => r.status === 429 && Number(r.headers.get('Retry-After')) > 0 && /^Too many tries\. Try again in (59|60) minutes\.$/.test(r.data.error)));
});
test('sessions: safe cookie, hashed in the database, gone after sign-out', async () => {
  const u = await newUser();
  for (const part of ['__Host-session=', 'HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/']) assert.ok(u.set.includes(part), part);
  const dump = JSON.stringify((await db.prepare('SELECT * FROM sessions').all()).results) + JSON.stringify((await db.prepare('SELECT * FROM login_codes').all()).results);
  assert.ok(!dump.includes(u.cookie.split('=')[1])); assert.ok(!dump.includes(inbox[u.email]));
  const second = await signIn(u.email);
  await call('POST', '/api/logout', { cookie: u.cookie });
  assert.equal((await call('GET', '/api/me', { cookie: u.cookie })).data.signedIn, false);
  assert.equal((await call('GET', '/api/me', { cookie: second.cookie })).data.signedIn, true);
  await call('POST', '/api/logout-everywhere', { cookie: second.cookie });
  assert.equal((await call('GET', '/api/me', { cookie: second.cookie })).data.signedIn, false);
});
test('other websites cannot act for a signed-in customer', async () => {
  const u = await newUser();
  for (const Origin of ['https://evil.example', 'null', '', SITE + '.evil.example'])
    assert.equal((await call('POST', '/api/logout', { cookie: u.cookie, headers: { Origin } })).status, 403);
  assert.equal((await call('POST', '/api/checkout', { cookie: u.cookie, body: { plan: 'monthly' }, headers: { 'Content-Type': 'text/plain' } })).status, 415);
});
test('11 and 14. scripts and database commands are only text', async () => {
  for (const email of ["a'; DROP TABLE users;--@example.com", '<script>alert(1)</script>@example.com', 'a@b', 'a@example.com\r\nBcc: x@example.com', { a: 1 }, null, 'x'.repeat(300) + '@example.com'])
    assert.equal((await call('POST', '/api/login/start', { body: { email } })).status, 400, String(email));
  const e = "o'brien+" + randomUUID() + '@example.com', u = await signIn(e);
  assert.equal((await call('GET', '/api/me', { cookie: u.cookie })).data.email, e);
  assert.equal((await call('GET', "/api/bank/secplus'%20OR%201=1", { cookie: u.cookie })).status, 404);
  assert.equal((await call('GET', '/api/me', { cookie: "__Host-session=' OR 1=1" })).data.signedIn, false);
});
test('huge and broken requests are refused, and errors give nothing away', async () => {
  assert.equal((await call('POST', '/api/login/start', { raw: '{"email":"' + 'a'.repeat(9000) + '"}' })).status, 413);
  assert.equal((await call('POST', '/api/login/start', { raw: '{bad' })).status, 400);
  const u = await newUser(); await hook(paid(u)); await db.prepare("UPDATE banks SET exam = 'gone' WHERE exam = 'secplus'").run();
  const r = await call('GET', '/api/bank/secplus', { cookie: u.cookie });
  await db.prepare("UPDATE banks SET exam = 'secplus' WHERE exam = 'gone'").run();
  assert.equal(r.status, 500); assert.ok(!/bank|sql|at /i.test(r.data.error));
  assert.equal(r.headers.get('Cache-Control'), 'private, no-store'); assert.equal(r.headers.get('X-Content-Type-Options'), 'nosniff');
});
test('other websites cannot even read, and browsers are told to keep answers to our own pages', async () => {
  const u = await newUser(); await hook(paid(u));
  for (const site of ['cross-site', 'same-site']) for (const p of ['/api/me', '/api/bank/secplus'])
    assert.equal((await call('GET', p, { cookie: u.cookie, headers: { 'Sec-Fetch-Site': site } })).status, 403, site + p);
  const r = await call('GET', '/api/bank/secplus', { cookie: u.cookie, headers: { 'Sec-Fetch-Site': 'same-origin' } });
  assert.equal(r.status, 200); assert.equal(r.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
});
test('one paid login cannot keep downloading questions all day', async () => {
  const u = await newUser(), other = await newUser(); await hook(paid(u)); await hook(paid(other));
  let hour = 0; while (hour < 40 && await bank(u) === 200) hour++;
  assert.equal(hour, 30);
  for (let i = 0; i < 3; i++) { await db.prepare("UPDATE rate_limits SET resets_at = 1 WHERE key = ?").bind('bank:' + u.id).run(); for (let k = 0; k < 30; k++) await bank(u); }
  await db.prepare("UPDATE rate_limits SET resets_at = 1 WHERE key = ?").bind('bank:' + u.id).run();
  assert.equal(await bank(u), 429); assert.equal(await bank(other), 200);
  assert.match((await call('GET', '/api/bank/secplus', { cookie: u.cookie })).data.error, /^Too many tries\. Try again in about 24 hours\.$/, 'the wait it names is true');
});
test('deleting an account removes it, but not while a subscription would keep charging', async () => {
  const u = await newUser(), id = 'sub_' + randomUUID();
  await hook(sub(u, id, 'created', 'active', secs() - 10));
  assert.equal((await call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } })).status, 409);
  await hook(sub(u, id, 'deleted', 'canceled'));
  assert.equal((await call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } })).status, 200);
  assert.equal(await db.prepare('SELECT id FROM users WHERE id = ?').bind(u.id).first(), null);
  assert.equal((await call('GET', '/api/me', { cookie: u.cookie })).data.signedIn, false);
});
const buy = (u, plan = 'monthly', exam) => call('POST', '/api/checkout', { cookie: u.cookie, body: { plan, exam, agreed: true } });
const openPage = async (u) => (await db.prepare('SELECT open_checkout FROM users WHERE id = ?').bind(u.id).first()).open_checkout;
const event = (type, object, created = secs()) => ({ id: 'evt_' + randomUUID(), type, livemode: false, created, data: { object } });
test('nobody can pay twice from two tabs', async () => {
  const u = await newUser();
  assert.equal((await buy(u)).status, 200); const first = await openPage(u);
  assert.equal((await buy(u, 'yearly')).status, 200); const second = await openPage(u);
  assert.equal(sessions.get(first).status, 'expired'); assert.equal(sessions.get(second).status, 'open');
  const many = await Promise.all(Array.from({ length: 6 }, () => buy(u)));
  assert.ok(many.every((r) => [200, 409].includes(r.status)));
  const pages = many.filter((r) => r.status === 200).length; assert.ok(pages >= 1); assert.equal([...sessions.values()].filter((s) => s.status === 'open' && s.owner === u.id).length, 1, 'only one page can be paid');
  const page = await openPage(u); Object.assign(sessions.get(page), { status: 'complete', subscription: 'sub_' + u.id });
  assert.equal((await buy(u, 'yearly')).status, 409, 'paid, but Stripe has not told us yet');
  assert.equal((await call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } })).status, 409);
  await hook(sub(u, 'sub_' + u.id, 'created', 'active'));
  assert.equal((await buy(u)).status, 409);
});
test('buying a second, different exam still works', async () => {
  const u = await newUser(); await buy(u, 'single', 'secplus'); const page = await openPage(u);
  sessions.get(page).status = 'complete'; const e = paid(u); e.data.object.id = page; await hook(e);
  assert.equal(await bank(u), 200); assert.equal((await buy(u, 'single', 'secplus')).status, 409);
  assert.equal((await buy(u, 'single', 'cissp')).status, 200);
});
test('the A+ bundle opens both exams, and one refund closes both', async () => {
  const cores = ['aplus-core1', 'aplus-core2'], both = (u) => Promise.all(cores.map((x) => bank(u, x)));
  const u = await newUser(); stripeCalls = [];
  assert.equal((await call('POST', '/api/checkout', { cookie: u.cookie, body: { plan: 'bundle', exam: 'cissp', price: 1 } })).status, 200);
  const f = stripeCalls.find((c) => c.path.endsWith('/checkout/sessions')).f;
  assert.equal(f['line_items[0][price]'], 'price_b'); assert.equal(f.mode, 'payment'); assert.equal(f['metadata[exam]'], 'aplus', 'the browser cannot pick what is in the bundle');
  const page = await openPage(u), e = paid(u, 'aplus'); sessions.get(page).status = 'complete'; Object.assign(e.data.object, { id: page, metadata: { user_id: u.id, exam: 'aplus', plan: 'bundle' } });
  await hook(e); await hook(e); assert.deepEqual(await both(u), [200, 200]); assert.equal(await bank(u, 'cissp'), 403);
  assert.equal((await call('GET', '/api/me', { cookie: u.cookie })).data.access.length, 2);
  assert.equal((await buy(u, 'bundle')).status, 409); assert.equal((await buy(u, 'single', 'aplus-core2')).status, 409); assert.equal((await buy(u, 'single', 'cissp')).status, 200);
  const pi = e.data.object.payment_intent, dp = (type, status) => hook(event('charge.dispute.' + type, { id: 'dp_' + u.id, status, payment_intent: pi }));
  await dp('created', 'needs_response'); assert.deepEqual(await both(u), [403, 403]); await dp('closed', 'won'); assert.deepEqual(await both(u), [200, 200]);
  await hook(event('charge.refunded', { refunded: true, payment_intent: pi })); assert.deepEqual(await both(u), [403, 403]);
  const early = await newUser(), p = paid(early, 'aplus'); p.data.object.metadata.plan = 'bundle';
  await hook(event('charge.refunded', { refunded: true, payment_intent: p.data.object.payment_intent })); await hook(p); assert.deepEqual(await both(early), [403, 403]);
  const half = await newUser(); await hook(paid(half, 'aplus-core1')); assert.equal((await buy(half, 'bundle')).status, 409, 'nobody pays twice for one exam');
  const fake = await newUser(), x = paid(fake, 'cissp'); x.data.object.metadata.plan = 'bundle'; await hook(x); await hook(paid(fake, 'aplus')); assert.equal(await bank(fake, 'cissp'), 403);
});
test('deleting an account closes the open checkout page first', async () => {
  const u = await newUser(); await buy(u); const page = await openPage(u), del = () => call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } });
  stripeDown = true; assert.equal((await del()).status, 500); stripeDown = false;
  assert.equal((await call('GET', '/api/me', { cookie: u.cookie })).data.signedIn, true, 'nothing is deleted if Stripe cannot be reached');
  assert.equal((await del()).status, 200); assert.equal(sessions.get(page).status, 'expired');
});
test('a payment for a deleted account is stopped, never kept quietly', async () => {
  const ghost = { id: randomUUID() }, id = 'sub_' + randomUUID(), e = sub(ghost, id, 'created', 'active'); stripeCalls = [];
  const count = async () => (await db.prepare("SELECT COUNT(*) n FROM audit_log WHERE action = 'paid_without_account'").first()).n, before = await count();
  stripeDown = true; assert.equal((await hook(e)).status, 500); stripeDown = false;
  assert.equal((await hook(e)).status, 200, 'Stripe tries again and it works');
  assert.ok(stripeCalls.some((c) => c.method === 'DELETE' && c.path.endsWith('/' + id)));
  await hook(paid(ghost));
  assert.equal(await count() - before, 2);
});
test('a refund that arrives before the purchase still counts', async () => {
  const u = await newUser(), e = paid(u);
  await hook(event('charge.refunded', { refunded: true, payment_intent: e.data.object.payment_intent }));
  await hook(e); assert.equal(await bank(u), 403);
});
test('a question from the bank changes nothing, and winning a dispute gives access back', async () => {
  const u = await newUser(), e = paid(u), pi = e.data.object.payment_intent, dp = (type, status, id = 'dp_' + u.id) => hook(event('charge.dispute.' + type, { id, status, payment_intent: pi }));
  await hook(e);
  await dp('created', 'warning_needs_response'); await dp('closed', 'warning_closed'); assert.equal(await bank(u), 200);
  await dp('created', 'needs_response'); assert.equal(await bank(u), 403);
  await dp('closed', 'won'); assert.equal(await bank(u), 200);
  await dp('created', 'needs_response'); assert.equal(await bank(u), 200, 'a late first event cannot undo the win');
  await dp('created', 'needs_response', 'dp2_' + u.id); await dp('closed', 'lost', 'dp2_' + u.id); assert.equal(await bank(u), 403);
  const r = await newUser(), p = paid(r); await hook(p); const q = p.data.object.payment_intent;
  await hook(event('charge.dispute.created', { id: 'dp_' + r.id, status: 'needs_response', payment_intent: q })); await hook(event('charge.refunded', { refunded: true, payment_intent: q }));
  await hook(event('charge.dispute.closed', { id: 'dp_' + r.id, status: 'won', payment_intent: q })); assert.equal(await bank(r), 403, 'refunded stays refunded');
});
test('a refund or dispute on a subscription cancels it in Stripe', async () => {
  for (const kind of ['refund', 'dispute']) {
    const u = await newUser(), id = 'sub_' + randomUUID(), charge = { id: 'ch_' + u.id, customer: 'cus_' + u.id, refunded: true, payment_intent: 'pi_' + u.id, created: secs(), metadata: {} };
    await db.prepare('UPDATE users SET stripe_customer = ? WHERE id = ?').bind('cus_' + u.id, u.id).run();
    await hook(sub(u, id, 'created', 'active', secs() - 9)); await hook(paid(u, 'cissp')); charges.set(charge.id, charge); stripeCalls = [];
    await hook(kind === 'refund' ? event('charge.refunded', { ...charge, metadata: { plan: 'single' } }) : event('charge.dispute.created', { id: 'dp_' + u.id, status: 'warning_needs_response', charge: charge.id, payment_intent: charge.payment_intent }));
    assert.equal(stripeCalls.length, 0, 'other payments leave the subscription alone');
    await hook(kind === 'refund' ? event('charge.refunded', charge) : event('charge.dispute.created', { id: 'dp_' + u.id, status: 'needs_response', charge: charge.id, payment_intent: charge.payment_intent }));
    assert.ok(stripeCalls.some((c) => c.method === 'DELETE' && c.path === '/v1/subscriptions/' + id), kind);
  }
});
test('a deleted subscription never comes back, and a late first state never locks out a payer', async () => {
  const u = await newUser(), id = 'sub_' + randomUUID(), t = secs();
  await hook(sub(u, id, 'updated', 'active', t)); await hook(sub(u, id, 'updated', 'incomplete', t)); assert.equal(await bank(u), 200);
  await hook(sub(u, id, 'deleted', 'canceled', t)); await hook(sub(u, id, 'updated', 'active', t)); await hook(sub(u, id, 'updated', 'active', t + 5)); assert.equal(await bank(u), 403);
});
test('strangers cannot sign in to a test site, where test cards would open the banks', { skip: !!CF }, async () => {
  const go = async (email, env) => (await ask('/api/login/start', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', 'CF-Connecting-IP': randomUUID() }, body: JSON.stringify({ email, human: 'person' }) }, env)).status;
  for (const TESTERS of [undefined, '', 'owner@example.com']) assert.equal(await go('stranger@example.com', { TESTERS }), 403);
  assert.equal(await go('Owner@example.com', { TESTERS: 'owner@example.com' }), 200);
  assert.equal(await go('stranger@example.com', { TESTERS: 'owner@example.com', LIVE: 'yes', STRIPE_SECRET_KEY: 'sk_live_x', TURNSTILE_SECRET: 'x', TURNSTILE_SITE_KEY: 'k' }), 200);
});
test('test purchases open nothing on the live site, and an exam taken off sale stays with its buyers', { skip: !!CF }, async () => {
  const u = await newUser(); await hook(paid(u));
  const open = async (env) => (await ask('/api/bank/secplus', { headers: { Cookie: u.cookie } }, env)).status;
  assert.equal(await open({ LIVE: 'yes', STRIPE_SECRET_KEY: 'sk_live_x', TURNSTILE_SECRET: 'x', TURNSTILE_SITE_KEY: 'k' }), 403);
  assert.equal(await open({ EXAMS: 'cissp', PAST_EXAMS: 'secplus' }), 200);
});
test('emails that keep failing never hold up the others', { skip: !!CF }, async () => {
  const good = await newUser(), all = []; for (let i = 0; i < 12; i++) all.push(await newUser());
  mailDown = true; for (const u of [...all, good]) await hook(sub(u, 'sub_' + u.id, 'created', 'active')); mailDown = false;
  await db.prepare('UPDATE emails SET tries = 9, claimed_at = 0 WHERE sent_at IS NULL AND user_id <> ?').bind(good.id).run(); await db.prepare('UPDATE emails SET claimed_at = 0 WHERE user_id = ?').bind(good.id).run();
  await worker.scheduled({}, { ...base, DB: db }); assert.equal(mails.filter((m) => m.to === good.email).length, 2, 'one failed try, then sent first');
});
test('renewals need a clear yes, and Stripe keeps the proof', async () => {
  const u = await newUser(); stripeCalls = [];
  for (const agreed of [undefined, false, 'true', 1]) assert.equal((await call('POST', '/api/checkout', { cookie: u.cookie, body: { plan: 'yearly', agreed } })).status, 400);
  assert.equal(stripeCalls.length, 0);
  assert.equal((await call('POST', '/api/checkout', { cookie: u.cookie, body: { plan: 'yearly', agreed: true } })).status, 200);
  const f = stripeCalls.find((c) => c.path.endsWith('/checkout/sessions')).f;
  assert.match(f['subscription_data[metadata][agreed_to]'], /^\$89 is charged today and every year.*A promo code lowers only the first payment\.$/); assert.ok(Date.parse(f['subscription_data[metadata][agreed_at]']));
});
test('sales tax is worked out by Stripe at checkout, and the terms say so', { skip: !!CF }, async () => {
  const u = await newUser();
  for (const plan of ['yearly', 'single']) for (const STRIPE_TAX of ['on', 'off']) {
    stripeCalls = [];
    const r = await ask('/api/checkout', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', Cookie: u.cookie }, body: JSON.stringify({ plan, exam: plan === 'single' ? 'secplus' : undefined, agreed: true }) }, { STRIPE_TAX });
    assert.equal(r.status, 200);
    const f = stripeCalls.find((c) => c.path.endsWith('/checkout/sessions')).f, on = STRIPE_TAX === 'on';
    assert.equal(f['automatic_tax[enabled]'], on ? 'true' : undefined); assert.equal(f['billing_address_collection'], on ? 'required' : undefined); assert.equal(f['customer_update[address]'], on ? 'auto' : undefined);
    if (plan === 'yearly') assert.match(f['subscription_data[metadata][agreed_to]'], /plus sales tax where it applies/);
  }
});
test('customers can only cancel their own subscription', async () => {
  const a = await newUser(), b = await newUser(), id = 'sub_' + randomUUID();
  for (const u of [a, b]) await db.prepare('UPDATE users SET stripe_customer = ? WHERE id = ?').bind('cus_' + u.id, u.id).run();
  await hook(sub(a, id, 'created', 'active', secs() - 20)); stripeCalls = [];
  assert.equal((await call('POST', '/api/cancel', { cookie: b.cookie, body: { subscription: id } })).status, 400);
  assert.equal(stripeCalls.length, 0);
  assert.equal((await call('POST', '/api/cancel', { cookie: a.cookie })).status, 200);
  assert.equal(stripeCalls[0].f['flow_data[subscription_cancel][subscription]'], id); assert.equal(stripeCalls[0].f.customer, 'cus_' + a.id);
  // A failed payment pauses access, but Stripe may still charge the card, so canceling must stay possible.
  await hook(sub(a, id, 'updated', 'past_due', secs() - 10));
  assert.equal(await bank(a), 403);
  assert.equal((await call('GET', '/api/me', { cookie: a.cookie })).data.canCancel, true);
  assert.equal((await call('POST', '/api/account/delete', { cookie: a.cookie, body: { confirm: a.email } })).status, 409);
  assert.equal((await call('POST', '/api/checkout', { cookie: a.cookie, body: { plan: 'monthly', agreed: true } })).status, 409);
  const stop = sub(a, id, 'updated', 'active'); stop.data.object.cancel_at_period_end = true; await hook(stop);
  assert.equal(await bank(a), 200, 'paid time stays open after canceling');
  assert.equal((await call('POST', '/api/cancel', { cookie: a.cookie })).status, 400);
});
test('joining sends the terms once, and yearly plans get a reminder 15 to 45 days ahead', { skip: !!CF }, async () => {
  const daily = () => worker.scheduled({}, { ...base, DB: db }), to = (u) => mails.filter((m) => m.to === u.email);
  const plan = async (days, extra = {}, metaPlan = 'yearly') => {
    const u = await newUser(), e = sub(u, 'sub_' + randomUUID(), 'created', 'active', secs(), secs() + days * 86400);
    e.data.object.metadata.plan = metaPlan; Object.assign(e.data.object, extra); await hook(e); await hook({ ...e, id: 'evt_' + randomUUID(), type: 'customer.subscription.updated' }); return u;
  };
  const far = await plan(60), near = await plan(30), late = await plan(16.5), stopped = await plan(30, { cancel_at_period_end: true }), monthly = await plan(20, { start_date: secs() - 365 * 86400 }, 'monthly');
  assert.equal(to(far).length, 1); assert.match(to(far)[0].text, /\$89 every year, until you cancel/); assert.match(to(far)[0].text, /Cancel subscription/);
  assert.equal(to(stopped).length, 0);
  await daily(); await db.prepare('UPDATE access SET started_at = started_at - 3600').run(); await daily(); // An hour later nothing is due again.
  assert.equal(to(far).length, 1); assert.equal(to(stopped).length, 0);
  for (const u of [near, late]) { assert.equal(to(u).length, 2); assert.match(to(u)[1].subject, /renews on/); }
  assert.equal(to(monthly).length, 2);
  const u = await newUser(); mailDown = true; // Sign-in needs email too, so sign in first and then break it.
  assert.equal((await hook(sub(u, 'sub_' + randomUUID(), 'created', 'active'))).status, 200, 'an email problem never blocks a paid customer'); mailDown = false;
  assert.equal(await bank(u), 200); await db.prepare('UPDATE emails SET claimed_at = claimed_at - 86400').run(); await daily(); await daily(); assert.equal(to(u).length, 2, 'tried again later, and sent once');
});
test('the live site refuses to run with test settings', async () => {
  for (const bad of [{ DEV_MAILBOX: 'on' }, { STRIPE_API: 'http://127.0.0.1' }, { LIVE: 'yes' }, { STRIPE_SECRET_KEY: 'sk_live_x' }, { HASH_KEY: 'short' }, { STRIPE_WEBHOOK_SECRET: '' }]) {
    assert.equal((await ask('/api/me', {}, bad)).status, 500, JSON.stringify(bad));
  }
});
test('an old session cannot delete the account, but a fresh sign-in can', async () => {
  const u = await newUser(), gone = () => call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } });
  await db.prepare('UPDATE sessions SET created_at = created_at - 3700 WHERE user_id = ?').bind(u.id).run();
  assert.equal((await gone()).status, 403);
  assert.ok(await db.prepare('SELECT id FROM users WHERE id = ?').bind(u.id).first());
  const again = await signIn(u.email);
  assert.equal((await call('POST', '/api/account/delete', { cookie: again.cookie, body: { confirm: u.email } })).status, 200);
});
test('a flood from one address is turned away before the database is touched', { skip: !!CF }, async () => {
  let seen = '', touched = false; const DB = { prepare() { touched = true; return db.prepare('SELECT 1'); } };
  const r = await ask('/api/me', { headers: { 'CF-Connecting-IP': '2001:db8:1:2:3:4:5:6', Cookie: '__Host-session=' + 'a'.repeat(64) } }, { DB, FLOOD: { limit: async (o) => { seen = o.key; return { success: false }; } } });
  assert.equal(r.status, 429); assert.equal(r.headers.get('Retry-After'), '60'); assert.equal(touched, false); assert.equal(seen, '2001:db8:1:2');
  assert.match(readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8'), /"name": "FLOOD"/);
});
test('the owner hears about an attack once, not every hour', { skip: !!CF }, async () => {
  const env = { ...base, DB: db, SUPPORT_EMAIL: 'owner@certtailor.test' }, u = await newUser(), t = secs();
  const alerts = async () => { mails = []; await worker.scheduled({}, env); return mails.filter((m) => m.to === 'owner@certtailor.test'); };
  await db.prepare("DELETE FROM rate_limits WHERE key LIKE 'bank-day:%' OR key LIKE 'told:%' OR key IN ('codes-day', 'wrong-day')").run();
  assert.equal((await alerts()).length, 0);
  await db.prepare("INSERT INTO rate_limits VALUES ('codes-day', 70, ?)").bind(t + 3000).run(); // The warning at the 70th code couldn't be sent.
  assert.deepEqual((await alerts()).map((m) => m.subject), ['CertTailor needs you: Sign-in emails may run out today']);
  await db.prepare("INSERT INTO rate_limits VALUES ('wrong-day', 100, ?)").bind(t + 3000).run();
  await db.prepare('INSERT INTO rate_limits VALUES (?, 120, ?)').bind('bank-day:' + u.id, t + 3000).run();
  mailDown = true; await alerts(); mailDown = false; // A warning that wasn't delivered must be tried again.
  const first = await alerts();
  assert.deepEqual(first.map((m) => m.subject).sort(), ['CertTailor needs you: Many wrong sign-in codes', 'CertTailor needs you: One account hit the daily download limit']);
  assert.ok(first.some((m) => m.text.includes(u.email)));
  assert.equal((await alerts()).length, 0);
  const more = []; for (let i = 0; i < 7; i++) { more.push(await newUser()); await db.prepare('INSERT INTO rate_limits VALUES (?, 120, ?)').bind('bank-day:' + more[i].id, t + 3000).run(); }
  const seen = [...await alerts(), ...await alerts(), ...await alerts()].map((m) => m.text).join();
  for (const x of more) assert.equal(seen.split(x.email).length, 2, 'every account is reported, and only once');
  mails = []; await worker.scheduled({}, { ...env, HASH_KEY: 'short' });
  assert.ok(mails.some((m) => /refusing to run/.test(m.subject)) && !mails.some((m) => m.text.includes(base.HASH_KEY)));
  await db.prepare("DELETE FROM rate_limits WHERE key LIKE 'bank-day:%' OR key LIKE 'told:%' OR key = 'wrong-day'").run();
});
const BOSS = 'owner@certtailor.test', watched = (more) => ({ ...base, DB: db, SUPPORT_EMAIL: BOSS, ...more }), toOwner = (re) => mails.filter((m) => m.to === BOSS && re.test(m.subject));
const quiet = async () => { mails = []; await db.prepare("DELETE FROM rate_limits WHERE key LIKE 'told:%' OR key = 'hourly'").run(); };
const askCode = (env) => ask('/api/login/start', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', 'CF-Connecting-IP': randomUUID() }, body: JSON.stringify({ email: randomUUID() + '@example.com' }) }, env);
test('the owner hears when someone paid and got no access, once', { skip: !!CF }, async () => {
  const u = await newUser(), old = secs() - 7200, s = (id, more) => ({ id, status: 'complete', payment_status: 'paid', created: old, subscription: null, metadata: { user_id: u.id }, ...more }), run = () => worker.scheduled({}, watched());
  await quiet(); const got = paid(u); await hook(got);
  recent = [s(got.data.object.id), s('cs_new', { created: secs() - 60 }), s('cs_unpaid', { payment_status: 'unpaid' }), s('cs_gone', { metadata: { user_id: randomUUID() } })];
  await run(); assert.equal(toOwner(/paid but/).length, 0, 'access given, just paid, not paid yet and deleted accounts are all fine');
  recent.push(s('cs_lost')); await run(); await run(); recent = [];
  assert.equal(toOwner(/paid but/).length, 1); assert.match(toOwner(/paid but/)[0].text, /cs_lost/);
});
test('the owner hears when Stripe refuses our key', { skip: !!CF }, async () => {
  await quiet(); stripeDown = true; await worker.scheduled({}, watched()); await worker.scheduled({}, watched()); stripeDown = false;
  assert.equal(toOwner(/Stripe/).length, 1);
});
test('the owner hears when a page breaks for a customer, once a day for each page', { skip: !!CF }, async () => {
  const u = await newUser(); await hook(sub(u, 'sub_' + randomUUID(), 'created', 'active')); await quiet();
  const env = watched({ EXAMS: base.EXAMS + ',netplus' }), open = () => ask('/api/bank/netplus', { headers: { Cookie: u.cookie } }, env);
  assert.equal((await open()).status, 500); assert.equal((await open()).status, 500);
  assert.equal(toOwner(/error/).length, 1); assert.match(toOwner(/error/)[0].text, /no bank loaded for netplus/);
  await ask('/api/me', {}, { ...env, HASH_KEY: 'short' }); assert.equal(toOwner(/error/).length, 1, 'a settings problem has its own warning');
});
test('when email is down, the owner is told another way, and the customer still gets a clear answer', { skip: !!CF }, async () => {
  const other = []; await quiet(); mailDown = true;
  const env = watched({ ALERT_TO: 'backup@example.test', BACKUP_MAIL: { send: async (m) => { other.push(m); } } });
  try { for (let i = 0; i < 3; i++) assert.equal((await askCode(env)).status, 503); } finally { mailDown = false; }
  assert.equal(other.length, 1); assert.equal(other[0].to, 'backup@example.test'); assert.equal(other[0].from, 'codes@certtailor.test'); assert.match(other[0].subject, /Sign-in emails are failing/);
  mailDown = true; try { assert.equal((await askCode(watched({ ALERT_TO: 'x@example.test', BACKUP_MAIL: { send: async () => { throw new Error('no'); } } }))).status, 503); } finally { mailDown = false; }
});
test('the owner hears when the hourly job has stopped', { skip: !!CF }, async () => {
  await quiet(); await askCode(watched()); assert.equal(toOwner(/hourly/).length, 0, 'a new site has not run it yet');
  await worker.scheduled({}, watched()); await askCode(watched()); assert.equal(toOwner(/hourly/).length, 0);
  await db.prepare("UPDATE rate_limits SET resets_at = 5 WHERE key = 'hourly'").run(); await askCode(watched()); await askCode(watched()); assert.equal(toOwner(/hourly/).length, 1);
  await quiet();
});
test('the owner is warned at the 70th code, once, and it never gets in the way of a customer', { skip: !!CF }, async () => {
  const owner = 'owner@certtailor.test', env = { ...base, DB: db, SUPPORT_EMAIL: owner }, late = [], clear = () => db.prepare("DELETE FROM rate_limits WHERE key IN ('codes-day', 'told:emails')").run();
  const start = async (ctx) => (await worker.fetch(new Request(SITE + '/api/login/start', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', 'CF-Connecting-IP': randomUUID() }, body: JSON.stringify({ email: randomUUID() + '@example.com' }) }), env, ctx)).status;
  const told = () => mails.filter((m) => m.to === owner && /run out today/.test(m.subject)).length;
  await clear(); mails = [];
  for (let i = 0; i < 69; i++) assert.equal(await start(), 200); // Codes that are asked for and never used count too.
  assert.equal(told(), 0);
  mailDown = owner; assert.equal(await start(), 200, 'the code still goes out when the warning can\'t'); mailDown = false; mails = [];
  await Promise.all([start(), start(), start()]); await worker.scheduled({}, env); assert.equal(told(), 1, 'tried again with the next code, and sent once');
  await db.prepare("UPDATE rate_limits SET resets_at = 1 WHERE key IN ('codes-day', 'told:emails')").run(); assert.equal(await start(), 200); assert.equal(told(), 1);
  await db.prepare("UPDATE rate_limits SET hits = 69 WHERE key = 'codes-day'").run(); await start(); assert.equal(told(), 2, 'a new day gets its own warning');
  await db.prepare("DELETE FROM rate_limits WHERE key = 'told:emails'").run(); let free; const real = env.DB, wait = new Promise((r) => (free = r));
  env.DB = { ...real, prepare: (q) => { const p = real.prepare(q); return /ON CONFLICT\(key\) DO UPDATE SET resets_at/.test(q) ? { bind: (...a) => ({ first: async () => { await wait; return p.bind(...a).first(); } }) } : p; } };
  assert.equal(await start({ waitUntil: (p) => late.push(p) }), 200, 'the customer doesn\'t wait for the warning'); assert.equal(late.length, 2, 'the hourly check and the warning'); assert.equal(told(), 2);
  free(); await Promise.all(late); assert.equal(told(), 3); await clear();
});
test('when codes cannot be sent, the customer reads a plain sentence', async () => {
  mailDown = true; const r = await call('POST', '/api/login/start', { body: { email: randomUUID() + '@example.com' } }); mailDown = false;
  assert.equal(r.status, 503); assert.equal(r.data.error, 'We can\'t send sign-in codes right now. Try again in a little while.'); assert.equal(r.headers.get('Set-Cookie'), null);
});
test('asking again and again for one person cannot block their network, or them', async () => {
  const go = async (ip, email) => (await call('POST', '/api/login/start', { body: { email }, headers: { 'CF-Connecting-IP': ip } })).status, count = async (list) => { let ok = 0; for (const [ip, email] of list) if (await go(ip, email) === 200) ok++; return ok; };
  const one = randomUUID() + '@example.com', two = randomUUID() + '@example.com';
  assert.equal(await count(Array.from({ length: 60 }, () => ['198.51.100.90', one])), 5);
  assert.equal(await go('198.51.100.90', randomUUID() + '@example.com'), 200, 'other people on the network can still sign in');
  assert.equal(await count(Array.from({ length: 40 }, (_, i) => ['2001:dba:1:' + i.toString(16) + '::1', two])), 5, 'one IPv6 network counts as one');
  assert.equal(await go('198.51.100.91', two), 200, 'and the person can still sign in from home');
});
const setCustomer = (u) => db.prepare('UPDATE users SET stripe_customer = ? WHERE id = ?').bind('cus_' + u.id, u.id).run();
const ended = (id) => stripeCalls.filter((c) => c.method === 'DELETE' && c.path === '/v1/subscriptions/' + id).length;
const refund = (u, extra = {}, at = secs()) => event('charge.refunded', { id: 'ch_' + u.id, customer: 'cus_' + u.id, refunded: true, payment_intent: 'pi_' + u.id, created: secs(), metadata: {}, ...extra }, at);
test('someone who just paid cannot pay again while Stripe\'s second message is late', async () => {
  const u = await newUser(), id = 'sub_' + u.id; await buy(u); Object.assign(sessions.get(await openPage(u)), { status: 'complete', subscription: id });
  await hook(sub(u, id, 'created', 'incomplete', secs() - 9)); assert.equal((await buy(u)).status, 409);
  await hook(sub(u, id, 'updated', 'active', secs() - 8)); assert.equal(await bank(u), 200);
  assert.equal([...sessions.values()].filter((s) => s.owner === u.id).length, 1, 'only one page was ever opened');
});
test('a first try that never finished cannot keep a refunded subscription open', async () => {
  const u = await newUser(), old = 'sub_old' + u.id, id = 'sub_' + u.id, t = secs(); await setCustomer(u);
  await hook(sub(u, old, 'created', 'incomplete', t - 90)); await hook(sub(u, old, 'updated', 'incomplete_expired', t - 80));
  assert.equal(await db.prepare('SELECT source FROM access WHERE source = ?').bind(old).first(), null);
  await hook(sub(u, id, 'created', 'active', t - 70)); stripeCalls = []; await hook(refund(u)); assert.equal(ended(id), 1);
  await hook(sub(u, id, 'updated', 'incomplete_expired', t - 75)); assert.equal(await bank(u), 200, 'an older message changes nothing');
  await hook(sub(u, id, 'updated', 'incomplete_expired', t - 60)); assert.equal(await bank(u), 403);
});
test('a refund that arrives before its subscription is sent again by Stripe, and nothing else is', async () => {
  const u = await newUser(), id = 'sub_' + u.id, e = refund(u), charge = e.data.object; await setCustomer(u); stripeCalls = []; charges.set(charge.id, charge);
  const d = event('charge.dispute.created', { id: 'dp_' + u.id, status: 'needs_response', charge: charge.id, payment_intent: charge.payment_intent });
  assert.equal((await hook(e)).status, 500); assert.equal((await hook(d)).status, 500);
  assert.equal((await hook(refund({ id: randomUUID() }))).status, 200, 'not our customer, or a deleted account');
  assert.equal((await hook(refund(u, { metadata: { plan: 'single' }, payment_intent: 'pi_x' + u.id }))).status, 200, 'a one-time purchase');
  const notices = async () => (await db.prepare("SELECT COUNT(*) n FROM audit_log WHERE detail LIKE '%no subscription that we know of%'").first()).n, n = await notices();
  assert.equal((await hook(refund(u, {}, secs() - 90000))).status, 200, 'after a day the owner is told instead'); assert.equal(await notices(), n + 1);
  await hook(sub(u, id, 'created', 'active', secs() - 5)); assert.equal((await hook(e)).status, 200); assert.equal(ended(id), 1);
  await hook(sub(u, id, 'deleted', 'canceled')); assert.equal((await hook(d)).status, 200); assert.equal(ended(id), 1); assert.equal(await bank(u), 403);
});
test('an unpaid subscription that was canceled is ended before a new purchase, and before the account is deleted', async () => {
  const stopped = async () => { const u = await newUser(), id = 'sub_' + u.id, e = sub(u, id, 'updated', 'past_due', secs() - 10); await setCustomer(u); await hook(sub(u, id, 'created', 'active', secs() - 20)); e.data.object.cancel_at_period_end = true; await hook(e); return u; };
  const a = await stopped(), b = await stopped(), del = () => call('POST', '/api/account/delete', { cookie: b.cookie, body: { confirm: b.email } }); stripeCalls = [];
  assert.equal((await buy(a)).status, 200); assert.equal(ended('sub_' + a.id), 1);
  assert.ok(stripeCalls.findIndex((c) => c.method === 'DELETE') < stripeCalls.findIndex((c) => c.path.endsWith('/checkout/sessions')), 'the old one ends first');
  stripeDown = true; assert.equal((await del()).status, 500); stripeDown = false; assert.equal((await call('GET', '/api/me', { cookie: b.cookie })).data.signedIn, true, 'nothing is deleted if it can\'t be ended');
  stripeCalls = []; assert.equal((await del()).status, 200); assert.equal(ended('sub_' + b.id), 1);
  const c = await newUser(); await hook(sub(c, 'sub_' + c.id, 'created', 'past_due')); stripeCalls = [];
  assert.equal((await buy(c, 'single', 'cissp')).status, 200); assert.equal(ended('sub_' + c.id), 0, 'one that can still be fixed is left alone');
});
test('Stripe, email or the human check never answering ends in a clear message, and nothing stays locked', { skip: !!CF }, async (t) => {
  const u = await newUser(), waits = [];
  t.mock.method(AbortSignal, 'timeout', (ms) => { waits.push(ms); const c = new AbortController(); setTimeout(() => c.abort(new Error('timed out')), 5); return c.signal; });
  const lock = async () => (await db.prepare('SELECT checkout_lock FROM users WHERE id = ?').bind(u.id).first()).checkout_lock;
  try {
    hang = 'api.stripe.com'; const r = await buy(u); assert.equal(r.status, 503); assert.match(r.data.error, /isn't answering/); assert.equal(await lock(), null);
    assert.equal((await call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } })).status, 200, 'no page is open, so there is nothing to ask Stripe');
    hang = 'api.resend.com'; assert.equal((await call('POST', '/api/login/start', { body: { email: randomUUID() + '@example.com' } })).status, 503);
    hang = 'challenges.cloudflare.com'; assert.equal((await ask('/api/login/start', { method: 'POST', headers: { Origin: SITE, 'Content-Type': 'application/json', 'CF-Connecting-IP': randomUUID() }, body: JSON.stringify({ email: 'a@example.com', human: 'person' }) }, { TURNSTILE_SECRET: 'x', TURNSTILE_SITE_KEY: 'k' })).status, 403);
  } finally { hang = ''; }
  assert.ok(waits.length >= 3 && waits.every((ms) => ms === 12000));
  const v = await newUser(); assert.equal((await buy(v)).status, 200); hang = 'api.stripe.com'; assert.equal((await buy(v, 'yearly')).status, 503); hang = '';
  assert.equal((await buy(v, 'yearly')).status, 200, 'it works again as soon as Stripe does'); assert.equal([...sessions.values()].filter((s) => s.owner === v.id && s.status === 'open').length, 1);
});
const noticed = async (words) => (await db.prepare("SELECT COUNT(*) n FROM audit_log WHERE action IN ('owner_notice', 'owner_told') AND detail LIKE ?").bind('%' + words + '%').first()).n;
test('a cookie name behind an odd invisible space is not a sign-in', async () => {
  const thief = await newUser(), victim = await newUser();
  for (const space of ['\u00a0', '\t', '  ']) assert.equal((await call('GET', '/api/me', { cookie: 'a=1;' + space + thief.cookie + '; ' + victim.cookie })).data.email, victim.email, JSON.stringify(space));
  assert.equal((await call('GET', '/api/me', { cookie: 'a=1; ' + victim.cookie + '; b=2' })).data.email, victim.email);
});
test('canceling while a payment is failing stops Stripe from trying the card again', async () => {
  const u = await newUser(), id = 'sub_' + u.id, stop = (at) => { const e = sub(u, id, 'updated', 'past_due', at); e.data.object.cancel_at_period_end = true; return e; };
  await setCustomer(u); await hook(sub(u, id, 'created', 'active', secs() - 90)); await hook(sub(u, id, 'updated', 'past_due', secs() - 80)); stripeCalls = [];
  subStates.set(id, { status: 'active' }); await hook(stop(secs() - 70)); assert.equal(ended(id), 0, 'paid again before this message came, so it stays');
  subStates.set(id, { status: 'past_due', cancel_at_period_end: true }); stripeDown = true; const r = await hook(stop(secs() - 60)); stripeDown = false; assert.equal(r.status, 500, 'so Stripe sends it again');
  assert.equal((await hook(stop(secs() - 60))).status, 200); assert.equal(ended(id), 1);
  const paidUp = sub(u, id, 'updated', 'active', secs() - 50); paidUp.data.object.cancel_at_period_end = true; subStates.set(id, { status: 'active', cancel_at_period_end: true });
  await hook(paidUp); assert.equal(ended(id), 1); assert.equal(await bank(u), 200, 'a paid month stays open to its end');
});
test('old messages about an ended subscription or a deleted account raise no false alarm', async () => {
  const u = await newUser(), old = 'sub_a' + u.id, id = 'sub_b' + u.id, two = await noticed('two subscriptions'), pay = await noticed('Refund a payment');
  await hook(sub(u, old, 'created', 'active', secs() - 90)); await hook(sub(u, old, 'deleted', 'canceled', secs() - 80)); await hook(sub(u, id, 'created', 'active', secs() - 70));
  await hook(sub(u, old, 'updated', 'active', secs() - 85)); assert.equal(await noticed('two subscriptions'), two); assert.equal(await bank(u), 200);
  await hook(sub(u, 'sub_c' + u.id, 'created', 'active', secs() - 60)); assert.equal(await noticed('two subscriptions'), two + 1, 'a real second one is reported');
  for (const state of ['gone', { status: 'canceled' }]) { const x = 'sub_' + randomUUID(); subStates.set(x, state); assert.equal((await hook(sub({ id: randomUUID() }, x, 'updated', 'active'))).status, 200); }
  assert.equal(await noticed('Refund a payment'), pay);
});
test('a refund is not lost when a returning customer\'s new subscription is still unknown', async () => {
  const u = await newUser(), old = 'sub_a' + u.id, id = 'sub_b' + u.id, t = secs(); await setCustomer(u); stripeCalls = [];
  await hook(sub(u, old, 'created', 'active', t - 5000)); await hook(sub(u, old, 'deleted', 'canceled', t - 4000));
  assert.equal((await hook(refund(u, { created: t - 4500 }))).status, 200, 'the old one ended already'); assert.equal(ended(old), 0);
  const e = refund(u, { payment_intent: 'pi_b' + u.id, created: t - 30 }); assert.equal((await hook(e)).status, 500, 'so Stripe sends it again');
  await hook(sub(u, id, 'created', 'active', t - 31)); assert.equal((await hook(e)).status, 200); assert.equal(ended(id), 1);
});
test('the owner hears when a won dispute leaves a subscriber without access', async () => {
  const u = await newUser(), v = await newUser(), p = paid(v), n = await noticed('You won a dispute'), won = (id, pi, type) => hook(event('charge.dispute.' + type, { id: 'dp_' + id, status: 'won', payment_intent: pi }));
  await won(u.id, 'pi_' + u.id, 'funds_reinstated'); await won(u.id, 'pi_' + u.id, 'closed'); assert.equal(await noticed('You won a dispute'), n + 1);
  await hook(p); await won(v.id, p.data.object.payment_intent, 'closed'); assert.equal(await noticed('You won a dispute'), n + 1, 'a one-time purchase simply opens again');
});
test('an error Stripe saved for one try does not block a customer all day', { skip: !!CF }, async (t) => {
  const u = await newUser(), key = () => stripeCalls.find((c) => c.path.endsWith('/customers')).idem, real = Date.now;
  stripeDown = true; stripeCalls = []; assert.equal((await buy(u)).status, 500); const first = key(); stripeDown = false;
  assert.match(first, new RegExp('^customer-' + u.id + '-\\d+$'));
  t.mock.method(Date, 'now', () => real() + 11 * 60000); stripeCalls = []; assert.equal((await buy(u)).status, 200); assert.notEqual(key(), first);
});
test('deleting an account cannot be used to keep the server busy', async () => {
  const u = await newUser(); await hook(sub(u, 'sub_' + u.id, 'created', 'active')); const all = [];
  for (let i = 0; i < 12; i++) all.push((await call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } })).status);
  assert.deepEqual(all, [...Array(10).fill(409), 429, 429]);
});
test('the log is kept for a year, and no longer', { skip: !!CF }, async () => {
  const t = secs(), year = 365 * 86400, ids = async () => (await db.prepare('SELECT id FROM audit_log WHERE id < 0 ORDER BY id').all()).results.map((r) => r.id);
  for (const [id, at] of [[-3, t - year - 5000], [-2, t - year - 10], [-1, t - year + 5000]]) await db.prepare("INSERT INTO audit_log (id, at, action) VALUES (?, ?, 'x')").bind(id, at).run();
  await worker.scheduled({}, { ...base, DB: db }); assert.deepEqual(await ids(), [-1]);
  await db.prepare('DELETE FROM audit_log WHERE id < 0').run();
});

/* ---------- Email list and visitor counts ---------- */
const OWNER = { OWNER_EMAIL: 'owner@example.com' };
const withEnv = async (method, path, o = {}, env) => { const r = await ask(path, { method, headers: { Origin: SITE, 'CF-Connecting-IP': o.ip || randomUUID(), ...(o.body ? { 'Content-Type': 'application/json' } : {}), ...(o.cookie ? { Cookie: o.cookie } : {}), ...o.headers }, body: o.body && JSON.stringify(o.body) }, env); const t = await r.text(); return { status: r.status, data: JSON.parse(t) }; };
const listed = (email) => db.prepare('SELECT * FROM subscribers WHERE email = ?').bind(email).first();
const join = (email, extra = {}, headers) => call('POST', '/api/news/join', { body: { email, from: 'tiktok-7', ...extra }, headers });
const linkTo = (email) => mails.filter((m) => m.to === email).at(-1)?.text.match(/#\/email\/confirm\/([0-9a-f]{64})/)?.[1];
const clearNews = () => db.prepare("DELETE FROM rate_limits WHERE key LIKE 'news-%'").run();
test('the email list needs a press on the emailed link, and leaving works without signing in', async () => {
  await clearNews(); const email = randomUUID() + '@example.com'; assert.deepEqual((await join(email)).data, { ok: true });
  const row = await listed(email), id = linkTo(email); assert.equal(row.confirmed_at, null, 'asking is not joining'); assert.equal(row.source, 'tiktok-7'); assert.equal(id, row.id);
  assert.equal((await call('POST', '/api/news/confirm', { body: { id } })).status, 200); const at = (await listed(email)).confirmed_at; assert.ok(at);
  assert.equal((await call('POST', '/api/news/confirm', { body: { id } })).status, 200); assert.equal((await listed(email)).confirmed_at, at);
  const before = mails.length; assert.deepEqual((await join(email)).data, { ok: true }, 'the answer does not say who is on the list'); assert.equal(mails.length, before, 'and no second email goes out');
  for (let i = 0; i < 2; i++) assert.equal((await call('POST', '/api/news/off', { body: { id } })).status, 200);
  assert.equal(await listed(email), null); assert.equal((await call('POST', '/api/news/confirm', { body: { id } })).status, 404);
});
test('made-up links, odd addresses and made-up sources are refused', async () => {
  await clearNews();
  for (const id of [undefined, '', '0'.repeat(63), "' OR 1=1 --", ['a'], { a: 1 }]) for (const p of ['confirm', 'off']) assert.equal((await call('POST', '/api/news/' + p, { body: { id } })).status, 404);
  assert.equal((await call('POST', '/api/news/confirm', { body: { id: '0'.repeat(64) } })).status, 404);
  for (const email of ['=cmd@example.com', '+1@example.com', '-a@example.com', 'no', '', null, 'a@b.c\r\nBcc: x@y.z']) assert.equal((await join(email)).status, 400, String(email));
  const e = randomUUID() + '@example.com'; await join(e, { from: "<script>'\"" }); assert.equal((await listed(e)).source, 'other');
  assert.equal((await call('POST', '/api/news/join', { body: { email: e }, headers: { Origin: 'https://evil.example' } })).status, 403);
});
test('nobody can fill a stranger\'s inbox or use up the sign-in emails with the list', async () => {
  await clearNews(); const name = randomUUID().slice(0, 8), before = mails.length;
  const r = []; for (const e of [name + '@example.com', name + '+1@example.com', name + '+2@example.com']) r.push((await join(e)).status);
  assert.deepEqual(r, [200, 200, 429]);
  for (let i = 0; i < 40; i++) assert.equal((await join(randomUUID() + '@example.com')).status, 200);
  assert.equal(mails.length - before, 25, 'the rest wait'); const waiting = (await db.prepare('SELECT COUNT(*) n FROM subscribers WHERE sent_at IS NULL AND confirmed_at IS NULL').first()).n; assert.ok(waiting >= 17);
  await newUser(); // Signing in still works.
  await db.prepare('DELETE FROM subscribers WHERE confirmed_at IS NULL').run(); await clearNews();
});
test('a failed or delayed list email goes out at the next hourly check, and unconfirmed addresses are deleted', { skip: !!CF }, async () => {
  await clearNews(); const email = randomUUID() + '@example.com', run = () => worker.scheduled({}, { ...base, DB: db });
  mailDown = email; assert.equal((await join(email)).status, 200); mailDown = false; assert.equal((await listed(email)).sent_at, null);
  mails = []; await run(); await run(); assert.equal(mails.filter((m) => m.to === email).length, 1);
  await db.prepare('UPDATE subscribers SET asked_at = asked_at - 8 * 86400 WHERE email = ?').bind(email).run(); await run(); assert.equal(await listed(email), null);
});
test('the list form needs the human check, and stays shut on the test site', async () => {
  const env = { TURNSTILE_SECRET: 'x', TURNSTILE_SITE_KEY: 'k' }, body = { email: randomUUID() + '@example.com' };
  assert.equal((await withEnv('POST', '/api/news/join', { body }, env)).status, 403);
  if (!CF) assert.equal((await withEnv('POST', '/api/news/join', { body: { ...body, human: 'person' } }, env)).status, 200);
  assert.equal((await withEnv('POST', '/api/news/join', { body }, { TESTERS: 'owner@example.com' })).status, 403);
});
test('the box at sign-in joins only with a clear yes, and deleting the account leaves the list', async () => {
  const go = async (extra) => { const email = randomUUID() + '@example.com', s = await call('POST', '/api/login/start', { body: { email } }), r = await call('POST', '/api/login/finish', { cookie: asked(s), body: { email, code: inbox[email], ...extra } }); assert.equal(r.status, 200); return { email, cookie: r.headers.get('Set-Cookie').split(';')[0] }; };
  for (const news of [undefined, false, 'true', 1]) assert.equal(await listed((await go({ news })).email), null);
  const u = await go({ news: true, from: 'reddit' }); assert.ok((await listed(u.email)).confirmed_at); assert.equal((await call('GET', '/api/me', { cookie: u.cookie })).data.news, true);
  assert.equal((await db.prepare('SELECT s.source FROM user_source s JOIN users u ON u.id = s.user_id WHERE u.email = ?').bind(u.email).first()).source, 'reddit');
  assert.equal((await call('POST', '/api/news/mine', { cookie: u.cookie, body: { on: false } })).status, 200); assert.equal(await listed(u.email), null);
  assert.equal((await call('POST', '/api/news/mine', { cookie: u.cookie, body: { on: true } })).status, 200); assert.ok(await listed(u.email));
  assert.equal((await call('POST', '/api/news/mine', { body: { on: true } })).status, 401);
  const n = async () => (await db.prepare('SELECT COUNT(*) n FROM user_source').first()).n, had = await n();
  assert.equal((await call('POST', '/api/account/delete', { cookie: u.cookie, body: { confirm: u.email } })).status, 200); assert.equal(await listed(u.email), null); assert.equal(await n(), had - 1);
});
const clearStats = () => db.batch([db.prepare('DELETE FROM stats'), db.prepare("DELETE FROM rate_limits WHERE key = 'stats-day'")]);
test('visit counts keep totals only, and junk adds nothing', async () => {
  await clearStats(); const see = (body) => call('POST', '/api/visit', { body });
  await see({ visit: true, from: 'tiktok-7', pages: ['home', 'home', 'exam:secplus', 'quiz:secplus'] }); await see({ visit: true, from: 'tiktok-7' });
  await see({ visit: 'yes', pages: ['nope', 'exam:made-up', 5, null, '__proto__', 'home|x'] }); await see({ pages: 'home' }); await see({});
  const rows = (await db.prepare('SELECT kind, name, source, n FROM stats ORDER BY kind, name').all()).results.map((r) => ({ ...r }));
  assert.deepEqual(rows, [{ kind: 'exam', name: 'secplus', source: '', n: 1 }, { kind: 'page', name: 'home', source: '', n: 2 }, { kind: 'quiz', name: 'secplus', source: '', n: 1 }, { kind: 'visit', name: '', source: 'tiktok-7', n: 2 }]);
  await see({ visit: true, from: 'x-100' }); assert.equal((await db.prepare("SELECT n FROM stats WHERE source = 'other'").first()).n, 1);
  assert.equal((await call('POST', '/api/visit', { body: { visit: true }, headers: { Origin: 'https://evil.example' } })).status, 403);
  await see({ pages: ['home', 'exams', 'practice', 'planner', 'tools', 'guide', 'pbq', 'flashcards', 'pricing', 'account'] });
  assert.ok((await db.prepare("SELECT COUNT(*) n FROM stats").first()).n <= 5 + 7, 'one message can write only a few rows');
});
test('a flood of visits stops being counted before it uses up the database', async () => {
  await clearStats(); await db.prepare("INSERT INTO rate_limits (key, hits, resets_at) VALUES ('stats-day', 7990, ?)").bind(secs() + 9000).run();
  const r = await Promise.all(Array.from({ length: 50 }, () => call('POST', '/api/visit', { body: { visit: true, from: 'direct' } })));
  assert.ok(r.every((x) => x.status === 200)); assert.equal((await db.prepare('SELECT SUM(n) n FROM stats').first()).n, 10); await newUser(); await clearStats();
});
test('only the owner can open the stats or the list, and it needs a new sign-in', { skip: !!CF }, async () => {
  const o = await signIn('owner@example.com'), u = await newUser(), get = (path, cookie, env = OWNER) => withEnv('GET', path, { cookie }, env);
  for (const p of ['/api/stats', '/api/stats/list']) {
    for (const c of [undefined, u.cookie]) assert.equal((await get(p, c)).status, 404); // The same answer as an address that doesn't exist.
    assert.equal((await get(p, o.cookie, {})).status, 404, 'nobody is the owner unless the settings name one'); assert.equal((await get(p, o.cookie)).status, 200);
    assert.equal((await withEnv('GET', p, { cookie: o.cookie, headers: { 'Sec-Fetch-Site': 'cross-site' } }, OWNER)).status, 403);
  }
  assert.equal((await get('/api/me', u.cookie)).data.owner, undefined); assert.equal((await get('/api/me', o.cookie)).data.owner, true);
  await db.prepare('UPDATE sessions SET created_at = created_at - 7200 WHERE user_id = ?').bind(o.id).run(); assert.equal((await get('/api/stats/list', o.cookie)).status, 403); assert.equal((await get('/api/stats', o.cookie)).status, 200);
  await db.prepare('UPDATE sessions SET created_at = created_at - 86400 WHERE user_id = ?').bind(o.id).run(); assert.equal((await get('/api/stats', o.cookie)).status, 403);
});
test('the stats page adds up visits, accounts and purchases, and the list holds only people who said yes', { skip: !!CF }, async () => {
  await clearStats(); await clearNews(); const o = await signIn('owner@example.com'), stats = async (q = '') => (await withEnv('GET', '/api/stats' + q, { cookie: o.cookie }, OWNER)).data, n = (l, k) => l.find((x) => x.name === k)?.n || 0, was = await stats();
  const email = randomUUID() + '@example.com', s = await call('POST', '/api/login/start', { body: { email } }); await call('POST', '/api/login/finish', { cookie: asked(s), body: { email, code: inbox[email], news: true, from: 'youtube-3' } });
  const id = (await db.prepare('SELECT id FROM users WHERE email = ?').bind(email).first()).id; const both = paid({ id }, 'aplus'); both.data.object.metadata.plan = 'bundle'; assert.equal((await hook(both)).status, 200);
  await call('POST', '/api/visit', { body: { visit: true, from: 'youtube-3', pages: ['pricing'] } }); const maybe = randomUUID() + '@example.com'; await join(maybe);
  const d = await stats('?days=7'); assert.equal(d.days, 7); assert.equal(n(d.sources, 'youtube-3'), 1); assert.equal(n(d.signups, 'youtube-3'), 1); assert.equal(n(d.sales, 'youtube-3'), 1, 'both A+ exams are one purchase'); assert.equal(n(d.pages, 'pricing'), 1);
  assert.equal(d.list.joined, was.list.joined + 1); assert.equal((await stats("?days=7;DROP TABLE users")).days, 30); assert.equal(JSON.stringify(d).includes('@'), false, 'no address in the stats');
  const list = (await withEnv('GET', '/api/stats/list', { cookie: o.cookie }, OWNER)).data.list; assert.ok(list.some((x) => x.email === email)); assert.ok(!list.some((x) => x.email === maybe));
  assert.equal((await call('POST', '/api/news/off', { body: { id: list.find((x) => x.email === email).unsubscribe.split('/').at(-1) } })).status, 200); assert.equal(await listed(email), null);
});
