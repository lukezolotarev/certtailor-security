/* CertTailor server (Cloudflare Worker).
   - Sign-in by a one-time code sent by email. There are no passwords to steal.
   - Full question banks live in the database and are sent only to people who paid.
   - Access is granted only by a Stripe webhook with a valid signature. The browser can never grant it. */

const MIN = 60, DAY = 86400;
const CODE_LIFE = 10 * MIN, CODE_TRIES = 5, SESSION_LIFE = 30 * DAY, SESSION_IDLE = 14 * DAY, MAX_SESSIONS = 5, MAX_BODY = 4096, MAX_WEBHOOK = 262144, BANKS_A_DAY = 120, MAX_WAIT = 12000;
const PLANS = { monthly: 'STRIPE_PRICE_MONTHLY', yearly: 'STRIPE_PRICE_YEARLY', single: 'STRIPE_PRICE_SINGLE', bundle: 'STRIPE_PRICE_BUNDLE' };
/** Two exams sold together, paid once. The buyer gets one access row per exam, both tied to the same payment. */
const BUNDLE = { id: 'aplus', exams: ['aplus-core1', 'aplus-core2'] };
/* The words customers see about renewals. The prices must match PRICE in app.js and the prices in Stripe (a test checks app.js). */
const RENEWS = { monthly: { name: 'Every exam, monthly', price: '$19.99', every: 'month' }, yearly: { name: 'Every exam, yearly', price: '$89', every: 'year' } };
const SECRETS = ['HASH_KEY', 'STRIPE_SECRET_KEY', 'STRIPE_WEBHOOK_SECRET'];

const now = () => Math.floor(Date.now() / 1000);
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

/** Every call to another company gives up after 12 seconds, so a slow one can't keep a customer waiting or hold a checkout open. */
const reach = (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(MAX_WAIT) });

class Stop extends Error { constructor(status, message, headers) { super(message); this.status = status; this.headers = headers; } }

async function hmac(key, text) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(text)));
}
/** Compares without stopping early, so timing gives nothing away. */
function same(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const send = (data, status, headers) => sendText(JSON.stringify(data), status, headers);
function sendText(json, status = 200, headers = {}) {
  return new Response(json, { status, headers: {
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer', 'Cross-Origin-Resource-Policy': 'same-origin', 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains', ...headers } });
}

async function readText(req, max) {
  if (Number(req.headers.get('Content-Length') || 0) > max) throw new Stop(413, 'Too large.');
  const reader = req.body?.getReader(), parts = [];
  let size = 0;
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) { await reader.cancel(); throw new Stop(413, 'Too large.'); }
    parts.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const p of parts) { all.set(p, at); at += p.length; }
  return new TextDecoder().decode(all);
}
async function readJSON(req) {
  if (!/^application\/json\b/i.test(req.headers.get('Content-Type') || '')) throw new Stop(415, 'Send JSON.');
  let body;
  const text = await readText(req, MAX_BODY);
  try { body = JSON.parse(text); } catch { throw new Stop(400, 'That request could not be read.'); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Stop(400, 'That request could not be read.');
  return body;
}

/** One atomic statement, so many requests at once cannot slip past the limit. */
async function limit(env, key, max, seconds) {
  const t = now();
  // A blocked request matches no row and writes nothing, so a flood can't use up the database's daily writes.
  const row = await env.DB.prepare(
    `INSERT INTO rate_limits (key, hits, resets_at) VALUES (?1, 1, ?2)
     ON CONFLICT(key) DO UPDATE SET
       hits = CASE WHEN resets_at <= ?3 THEN 1 ELSE hits + 1 END,
       resets_at = CASE WHEN resets_at <= ?3 THEN ?2 ELSE resets_at END
     WHERE hits < ?4 OR resets_at <= ?3
     RETURNING hits, resets_at`).bind(key, t + seconds, t, max).first();
  if (row) return row;
  const wait = await env.DB.prepare('SELECT resets_at FROM rate_limits WHERE key = ?').bind(key).first();
  const left = Math.max(1, (wait?.resets_at || t) - t); // Some limits last an hour, others a day.
  const time = left > 60 * MIN ? 'about ' + Math.ceil(left / (60 * MIN)) + ' hours' : left > MIN ? Math.ceil(left / MIN) + ' minutes' : 'a minute';
  throw new Stop(429, `Too many tries. Try again in ${time}.`, { 'Retry-After': String(left) });
}
const audit = (env, user, action, detail = null) =>
  env.DB.prepare('INSERT INTO audit_log (at, user_id, action, detail) VALUES (?, ?, ?, ?)').bind(now(), user, action, detail);

/* ---------- Sign-in ---------- */
const COOKIE = '__Host-session', ASKED = '__Host-login';
const cookie = (value, age) => `${COOKIE}=${value}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
/** Only a plain space may come before the name. Browsers protect "__Host-" names, but not the same name behind an odd invisible space. */
const readCookie = (req, name) => (req.headers.get('Cookie') || '').match(new RegExp('(?:^|; ?)' + name + '=([0-9a-f]{64})(?:;|$)'))?.[1];
/** One home or server usually holds a whole IPv6 /64 block, so the block counts as one address. Otherwise it could dodge every limit. */
function clientIP(req, groups = 4) {
  const ip = req.headers.get('CF-Connecting-IP') || 'local';
  if (!ip.includes(':') || ip.includes('.')) return ip;
  const [head, tail] = ip.toLowerCase().split('::'), a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const all = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return all.slice(0, groups).map((x) => x.replace(/^0+(?=.)/, '')).join(':');
}

function cleanEmail(value) {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  // Plain characters only. Look-alike letters and invisible ones could pass for someone else's address.
  if (email.length > 254 || !/^[\x21-\x7e]+$/.test(email) || !/^[^\s@<>"(),:;\\[\]]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(email)) throw new Stop(400, 'Enter a full email address, like name@example.com.');
  return email;
}

/** name+1@ and name+2@ share one inbox, and Gmail ignores dots too. Only for counting codes: the account keeps the address as typed. */
function oneInbox(email) {
  const [name, host] = email.split('@'), plain = name.replace(/\+.*/, '');
  return /^(gmail|googlemail)\.com$/.test(host) ? plain.replaceAll('.', '') + '@gmail.com' : plain + '@' + host;
}

/** Stripe's test cards are public, so on a test site anyone could "buy" the full banks. Only the addresses in TESTERS can sign in there. */
const isLocal = (env) => /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(env.SITE || '');
function onlyTesters(env, email) {
  if (env.LIVE === 'yes' || isLocal(env) || env.TESTERS === '*') return;
  if (!String(env.TESTERS || '').toLowerCase().split(',').includes(email)) throw new Stop(403, 'Sign-in opens when CertTailor launches.');
}

async function sendEmail(env, to, subject, text, idem) {
  const r = await reach('https://api.resend.com/emails', { method: 'POST',
    headers: { Authorization: 'Bearer ' + env.EMAIL_API_KEY, 'Content-Type': 'application/json', ...(idem ? { 'Idempotency-Key': idem } : {}) },
    body: JSON.stringify({ from: env.EMAIL_FROM, to: [to], subject, text, ...(env.SUPPORT_EMAIL ? { reply_to: env.SUPPORT_EMAIL } : {}) }) });
  if (!r.ok) throw new Error('email provider answered ' + r.status);
}
/** Tells the owner about something only a person can sort out, such as a refund. An email problem never breaks the request. */
async function alertOwner(env, subject, text, idem) {
  console.error('needs a person: ' + subject);
  if (!env.SUPPORT_EMAIL) return true;
  try { await sendEmail(env, env.SUPPORT_EMAIL, 'CertTailor needs you: ' + subject, text, idem); return true; }
  catch (e) { console.error('alert: ' + e.message); }
  // The usual email service may be the thing that broke. Cloudflare can send to one confirmed address of ours for free.
  if (!env.BACKUP_MAIL || !env.ALERT_TO) return false;
  try { await env.BACKUP_MAIL.send({ to: env.ALERT_TO, from: env.EMAIL_FROM.split(/[<>]/).find((x) => x.includes('@')).trim(), subject: 'CertTailor needs you: ' + subject, text }); return true; }
  catch (e) { console.error('backup alert: ' + e.message); return false; }
}
/** Warns the owner once per key, until the time given. If the email can't be sent, the next check tries again. */
async function warnOwner(env, key, until, subject, text) {
  const first = await env.DB.prepare(`INSERT INTO rate_limits (key, hits, resets_at) VALUES (?1, 1, ?2)
    ON CONFLICT(key) DO UPDATE SET resets_at = ?2 WHERE resets_at <= ?3 RETURNING key`).bind('told:' + key, until, now()).first();
  if (first && !await alertOwner(env, subject, text, 'told-' + key + '-' + until)) await env.DB.prepare('DELETE FROM rate_limits WHERE key = ?').bind('told:' + key).run();
}
const warnManyCodes = (env, until) => warnOwner(env, 'emails', until, 'Sign-in emails may run out today', `At least ${MANY_CODES} sign-in codes were asked for in the last day, and each one is an email. Resend's free plan stops at 100 emails a day. After that, new customers can't sign in or buy.\n\nWhat to do: docs/incident-plan.md, part 8.`);
/** Runs after the answer has gone out, so it can't slow down or break what the customer is doing. */
async function onTheSide(ctx, work) {
  const safe = work.catch((e) => console.error('warning: ' + e.message));
  if (ctx?.waitUntil) ctx.waitUntil(safe); else await safe;
}
/** The hourly job can't report that it stopped, so sign-ins check on it. Each run leaves a mark that is good for 3 hours. */
async function checkHourly(env) {
  const mark = await env.DB.prepare("SELECT resets_at FROM rate_limits WHERE key = 'hourly'").first();
  if (mark && mark.resets_at <= now()) await warnOwner(env, 'hourly-stopped', now() + DAY, 'The hourly job has stopped', `The job that sends warnings, plan emails and reminders hasn't run for at least 3 hours. Sign-in and buying still work.\n\nWhat to do: docs/incident-plan.md, part 12.`);
}
/** Payment notices are saved together with the payment event and sent afterwards, so a failed email is tried again every hour. */
async function sendNotices(env) {
  const rows = (await env.DB.prepare("SELECT id, detail FROM audit_log WHERE action = 'owner_notice' ORDER BY id LIMIT 20").all()).results;
  for (const r of rows) if (await alertOwner(env, ...JSON.parse(r.detail), 'notice-' + r.id)) await env.DB.prepare("UPDATE audit_log SET action = 'owner_told' WHERE id = ?").bind(r.id).run();
}
async function sendCode(env, email, code) {
  if (env.DEV_MAILBOX === 'on') { // Local testing only. checkSetup() refuses this setting on the live site.
    await env.DB.prepare('INSERT INTO audit_log (at, user_id, action, detail) VALUES (?, NULL, ?, ?)').bind(now(), 'dev_code', email + ' ' + code).run();
    return;
  }
  await sendEmail(env, email, 'Your CertTailor sign-in code',
    `Your sign-in code is ${code}\n\nIt works once and stops working after 10 minutes. CertTailor will never ask you for this code.\n\nIf you didn't ask for it, you can ignore this email.`);
}

/** Cloudflare Turnstile. It stops scripts from asking for thousands of codes and using up the email allowance. */
async function checkHuman(req, env, token) {
  if (!env.TURNSTILE_SECRET) return; // checkSetup() makes it required once real payments are on.
  const no = new Stop(403, 'The "are you human" check didn\'t finish. Wait a moment, then try again.');
  if (typeof token !== 'string' || !token || token.length > 2048) throw no;
  const d = await reach('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token, remoteip: req.headers.get('CF-Connecting-IP') || '' }) }).then((r) => r.json()).catch(() => ({}));
  if (d.success !== true || d.hostname !== new URL(env.SITE).hostname) throw no;
}

/* Each code belongs to the browser that asked for it. A stranger who knows an email address can ask for codes too,
   but can't cancel the owner's code or use up its tries. */
// These are per network address, and a campus or phone company can put many people behind one. The human check and the limits per person are the tight ones.
// Resend's free plan sends 100 emails a day for the whole site, so no single network may use most of them. Raise both start limits after moving to the paid plan.
const STARTS_AN_HOUR = 30, STARTS_A_DAY = 60, WRONG_AN_HOUR = 200;
async function startLogin(req, env, ctx) {
  const body = await readJSON(req), email = cleanEmail(body.email), ip = await hmac(env.HASH_KEY, 'ip:' + clientIP(req)), net = await hmac(env.HASH_KEY, 'net:' + clientIP(req, 3));
  const person = await hmac(env.HASH_KEY, 'email:' + oneInbox(email));
  onlyTesters(env, email);
  await checkHuman(req, env, body.human); // First, so a try without the check can't use up anyone's limits.
  // One person on one network comes first. Asking again and again for the same address then can't use up what everyone on that network shares.
  await limit(env, 'start-pair:' + person + net, 5, 60 * MIN);
  await limit(env, 'start-ip:' + ip, STARTS_AN_HOUR, 60 * MIN);
  await limit(env, 'start-net:' + net, STARTS_A_DAY, DAY);
  await limit(env, 'start-email:' + person, 20, 60 * MIN);
  const today = await limit(env, 'codes-day', 1e9, DAY); // Only counts, so the owner gets a warning before the email allowance runs out.
  // 8 digits, drawn without bias.
  let n; do { n = crypto.getRandomValues(new Uint32Array(1))[0]; } while (n >= 4200000000);
  const code = String(n % 100000000).padStart(8, '0'), asked = randomHex(32), id = await hmac(env.HASH_KEY, 'login:' + asked);
  await env.DB.prepare('INSERT INTO login_codes (id, email, code_hash, tries, expires_at) VALUES (?, ?, ?, 0, ?)')
    .bind(id, email, await hmac(env.HASH_KEY, 'code:' + id + ':' + email + ':' + code), now() + CODE_LIFE).run();
  try { await sendCode(env, email, code); }
  catch (e) {
    console.error('sign-in code: ' + e.message);
    await onTheSide(ctx, warnOwner(env, 'email-down', now() + DAY, 'Sign-in emails are failing', `A customer just asked for a sign-in code and the email couldn't be sent, so nobody new can sign in or buy.\n\nReason: ${e.message}\n\nWhat to do: docs/incident-plan.md, part 10.`));
    throw new Stop(503, 'We can\'t send sign-in codes right now. Try again in a little while.');
  }
  await onTheSide(ctx, checkHourly(env));
  if (today.hits >= MANY_CODES) { // Sent on the side, so it can't slow down or stop this customer's sign-in.
    const warning = warnManyCodes(env, today.resets_at).catch((e) => console.error('warning: ' + e.message));
    if (ctx?.waitUntil) ctx.waitUntil(warning); else await warning;
  }
  return send({ ok: true }, 200, { 'Set-Cookie': `${ASKED}=${asked}; Path=/; Max-Age=${CODE_LIFE}; HttpOnly; Secure; SameSite=Strict` }); // Same answer whether or not the account exists.
}

async function finishLogin(req, env) {
  const body = await readJSON(req), email = cleanEmail(body.email), code = typeof body.code === 'string' ? body.code.replace(/\s/g, '') : '';
  const wrong = new Stop(401, 'That code is wrong or has expired. Use the newest code in this same browser, or ask for a new one.');
  const asked = readCookie(req, ASKED);
  // Only a real guess counts toward the network's limit. Junk without the cookie can't guess anything, and must not lock out other people there.
  if (!asked || !/^\d{8}$/.test(code)) throw wrong;
  const id = await hmac(env.HASH_KEY, 'login:' + asked);
  // Count the try before checking it, so parallel guesses are counted too.
  const row = await env.DB.prepare('UPDATE login_codes SET tries = tries + 1 WHERE id = ? AND email = ? AND expires_at > ? AND tries < ? RETURNING code_hash')
    .bind(id, email, now(), CODE_TRIES).first();
  if (!row) throw wrong; // A made-up cookie, or a code that is used up or too old.
  if (!same(row.code_hash, await hmac(env.HASH_KEY, 'code:' + id + ':' + email + ':' + code))) {
    await limit(env, 'finish-ip:' + await hmac(env.HASH_KEY, 'ip:' + clientIP(req)), WRONG_AN_HOUR, 60 * MIN);
    await limit(env, 'wrong-day', 1e9, DAY); // Only counts, so the hourly check can warn the owner.
    throw wrong;
  }
  const used = await env.DB.prepare('DELETE FROM login_codes WHERE id = ? RETURNING id').bind(id).first();
  if (!used) throw wrong; // Someone else used the same code a moment ago.
  const fresh = await env.DB.prepare('INSERT INTO users (id, email, created_at) VALUES (?, ?, ?) ON CONFLICT(email) DO NOTHING RETURNING id').bind(crypto.randomUUID(), email, now()).first();
  const user = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
  const token = randomHex(32);
  await env.DB.batch([
    env.DB.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)').bind(await hmac(env.HASH_KEY, 'session:' + token), user.id, now(), now() + SESSION_IDLE),
    // Five devices at a time. A sixth sign-in signs out the oldest, which also limits account sharing.
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1 AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE user_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2)').bind(user.id, MAX_SESSIONS),
    audit(env, user.id, 'signed_in'),
  ]);
  const extra = [...(fresh ? [env.DB.prepare('INSERT OR IGNORE INTO user_source (user_id, source) VALUES (?, ?)').bind(user.id, cleanSource(body.from))] : []),
    ...(body.news === true && listable(email) ? [addNews(env, email, cleanSource(body.from))] : [])];
  if (extra.length) await env.DB.batch(extra).catch((e) => console.error('sign-up extras: ' + e.message)); // Never in the way of signing in.
  return send({ ok: true }, 200, { 'Set-Cookie': cookie(token, SESSION_LIFE) });
}

async function whoami(req, env, needed = true) {
  const token = readCookie(req, COOKIE), hash = token && await hmac(env.HASH_KEY, 'session:' + token);
  const user = hash && await env.DB.prepare(`SELECT u.id, u.email, u.stripe_customer, s.created_at AS signed_in, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?`).bind(hash, now()).first();
  if (!user && needed) throw new Stop(401, 'Sign in first.');
  // A sign-in ends after 14 days without use, so a forgotten one on a shared computer closes by itself, and after 30 days in any case.
  const until = user ? Math.min(user.signed_in + SESSION_LIFE, now() + SESSION_IDLE) : 0;
  if (user && until - user.expires_at >= DAY) await env.DB.prepare('UPDATE sessions SET expires_at = ? WHERE token_hash = ?').bind(until, hash).run(); // At most one write a day.
  return user ? { ...user, session: hash } : null;
}

/* ---------- Email list ----------
   Nobody joins without a clear yes. An address from the sign-up box must also press a button in an email first, so nobody can sign up a stranger.
   Someone who signs in has already proved the address, so their tick on the sign-in page is enough. */
const NEWS_A_DAY = 25; // Confirmation emails share Resend's 100 a day with sign-in codes, and sign-in comes first. The rest wait for the next hourly check. Raise this on the paid plan.
/** Where someone came from, such as "tiktok" or "tiktok-7" for one video. Only names on this list are kept, so nobody can fill the database with made-up ones. */
const SOURCE = /^(direct|other|tiktok|youtube|instagram|facebook|reddit|discord|linkedin|x|google|bing|email|friend)(-[1-9]\d?)?$/;
const cleanSource = (v) => typeof v === 'string' && SOURCE.test(v) ? v : 'other';
/** A spreadsheet would run an address that starts like a formula. */
const listable = (email) => !/^[=+\-@]/.test(email);
const newsId = (v) => { if (typeof v !== 'string' || !/^[0-9a-f]{64}$/.test(v)) throw new Stop(404, 'That link doesn\'t work. Copy the whole link from the email.'); return v; };

async function joinNews(req, env, ctx) {
  const body = await readJSON(req), email = cleanEmail(body.email), ip = await hmac(env.HASH_KEY, 'ip:' + clientIP(req));
  if (!listable(email)) throw new Stop(400, 'Enter a full email address, like name@example.com.');
  onlyTesters(env, email);
  await checkHuman(req, env, body.human);
  await limit(env, 'news-person:' + await hmac(env.HASH_KEY, 'email:' + oneInbox(email)), 2, DAY); // Nobody can fill a stranger's inbox with these.
  await limit(env, 'news-ip:' + ip, 20, 60 * MIN);
  await env.DB.prepare(`INSERT INTO subscribers (id, email, source, asked_at) VALUES (?1, ?2, ?3, ?4)
    ON CONFLICT(email) DO UPDATE SET asked_at = ?4, sent_at = NULL WHERE confirmed_at IS NULL`).bind(randomHex(32), email, cleanSource(body.from), now()).run();
  const mail = sendNewsChecks(env).catch((e) => console.error('news: ' + e.message)); // A failed email is tried again every hour.
  if (ctx?.waitUntil) ctx.waitUntil(mail); else await mail;
  return send({ ok: true }); // Same answer whether or not the address is already on the list.
}
async function sendNewsChecks(env) {
  const rows = (await env.DB.prepare('SELECT id, email, asked_at FROM subscribers WHERE confirmed_at IS NULL AND sent_at IS NULL ORDER BY asked_at LIMIT 25').all()).results;
  for (const m of rows) {
    const mine = await env.DB.prepare('UPDATE subscribers SET sent_at = ? WHERE id = ? AND sent_at IS NULL RETURNING id').bind(now(), m.id).first();
    if (!mine) continue; // Another request is sending this one.
    try {
      await limit(env, 'news-day', NEWS_A_DAY, DAY);
      await sendEmail(env, m.email, 'Confirm your email for CertTailor updates',
        `Someone asked for CertTailor study tips and exam updates at this address.\n\nIf that was you, open this link and press Confirm:\n${env.SITE}/#/email/confirm/${m.id}\n\nIf it wasn't you, ignore this email. You won't be added to the list, and the address is deleted after 7 days.`, 'news-' + m.id.slice(0, 16) + '-' + m.asked_at);
    } catch (e) {
      await env.DB.prepare('UPDATE subscribers SET sent_at = NULL WHERE id = ? AND confirmed_at IS NULL').bind(m.id).run();
      if (e instanceof Stop) return; // Today's share is used up. The next hourly check goes on.
      console.error('news email: ' + e.message);
    }
  }
}
async function confirmNews(req, env) {
  const id = newsId((await readJSON(req)).id);
  const row = await env.DB.prepare('UPDATE subscribers SET confirmed_at = COALESCE(confirmed_at, ?) WHERE id = ? RETURNING id').bind(now(), id).first();
  if (!row) throw new Stop(404, 'That link has expired. Sign up again and we\'ll send a new one.');
  return send({ ok: true });
}
/** Works from the link alone, with no sign-in, and gives the same answer the second time. */
async function leaveNews(req, env) {
  await env.DB.prepare('DELETE FROM subscribers WHERE id = ?').bind(newsId((await readJSON(req)).id)).run();
  return send({ ok: true });
}
const addNews = (env, email, source) => env.DB.prepare(`INSERT INTO subscribers (id, email, source, asked_at, confirmed_at) VALUES (?1, ?2, ?3, ?4, ?4)
  ON CONFLICT(email) DO UPDATE SET confirmed_at = COALESCE(confirmed_at, ?4)`).bind(randomHex(32), email, source, now());
/** The switch on the account page. */
async function myNews(req, env) {
  const user = await whoami(req, env), on = (await readJSON(req)).on === true;
  await limit(env, 'news-mine:' + user.id, 20, 60 * MIN);
  if (on && !listable(user.email)) throw new Stop(400, 'This address can\'t join the list.');
  await (on ? addNews(env, user.email, 'other') : env.DB.prepare('DELETE FROM subscribers WHERE email = ?').bind(user.email)).run();
  return send({ ok: true });
}

/* ---------- Visitor counts ----------
   Totals per day only: how many visits, from where, and which pages. Nothing here says who a visitor is. No cookie, no visitor number, no network address. */
const PAGES = ['home', 'exams', 'practice', 'planner', 'tools', 'guide', 'pbq', 'flashcards', 'pricing', 'account', 'results', 'other'];
const day = (t) => new Date(t * 1000).toLocaleDateString('en-CA', { timeZone: 'America/New_York' }); // 2026-12-28
async function countVisit(req, env) {
  // Counts per address inside Cloudflare, for a minute, and saves nothing.
  if (env.VISITS && !(await env.VISITS.limit({ key: clientIP(req) })).success) return send({ ok: true });
  const b = await readJSON(req), exams = sellable(env), rows = new Map();
  const add = (kind, name, source = '') => { const k = kind + '|' + name + '|' + source; if (rows.has(k) || rows.size < 7) rows.set(k, (rows.get(k) || 0) + 1); };
  if (b.visit === true) add('visit', '', cleanSource(b.from));
  for (const p of Array.isArray(b.pages) ? b.pages.slice(0, 30) : []) {
    if (typeof p !== 'string') continue;
    const [kind, exam] = p.split(':');
    if ((kind === 'exam' || kind === 'quiz') && exams.includes(exam)) add(kind, exam); else if (PAGES.includes(p)) add('page', p);
  }
  if (!rows.size) return send({ ok: true });
  // The free database allows 100,000 writes a day, and sign-in needs some of them. After this many the counting stops until tomorrow and nothing else does.
  try { await limit(env, 'stats-day', Number(env.STATS_A_DAY) || 8000, DAY); } catch (e) { if (e instanceof Stop) return send({ ok: true }); throw e; }
  const today = day(now());
  await env.DB.batch([...rows].map(([k, n]) => { const [kind, name, source] = k.split('|');
    return env.DB.prepare('INSERT INTO stats (day, kind, name, source, n) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(day, kind, name, source) DO UPDATE SET n = n + ?5').bind(today, kind, name, source, n); }));
  return send({ ok: true });
}

/* ---------- The owner's page ----------
   It only reads. Everyone else gets the same answer as for a page that doesn't exist. */
const isOwner = (env, user) => !!user && !!env.OWNER_EMAIL && user.email === String(env.OWNER_EMAIL).toLowerCase();
async function owner(req, env, freshFor) {
  const user = await whoami(req, env, false);
  if (!isOwner(env, user)) throw new Stop(404, 'Not found.');
  if (user.signed_in < now() - freshFor) throw new Stop(403, 'Sign out and sign in again first. This page needs a newer sign-in.');
  await limit(env, 'owner:' + user.id, 120, 60 * MIN);
  return user;
}
async function stats(req, env) {
  await owner(req, env, DAY);
  const asked = Number(new URL(req.url).searchParams.get('days')), days = [7, 30, 90].includes(asked) ? asked : 30, since = now() - (days - 1) * DAY, from = day(since), live = liveMode(env);
  const start = now() - days * DAY, all = async (sql, ...a) => (await env.DB.prepare(sql).bind(...a).all()).results;
  const count = (kind, by) => all(`SELECT ${by} AS name, SUM(n) AS n FROM stats WHERE day >= ? AND kind = ? GROUP BY ${by} ORDER BY n DESC`, from, kind); // `by` is a column name written here, never from the request.
  const full = await env.DB.prepare("SELECT hits FROM rate_limits WHERE key = 'stats-day' AND resets_at > ?").bind(now()).first();
  return send({ days, today: day(now()), byDay: await all("SELECT day AS name, SUM(n) AS n FROM stats WHERE day >= ? AND kind = 'visit' GROUP BY day ORDER BY day", from),
    sources: await count('visit', 'source'), pages: await count('page', 'name'), exams: await count('exam', 'name'), quizzes: await count('quiz', 'name'),
    signups: await all("SELECT COALESCE(s.source, 'other') AS name, COUNT(*) AS n FROM users u LEFT JOIN user_source s ON s.user_id = u.id WHERE u.created_at >= ? GROUP BY 1", start),
    // Both A+ exams are one purchase with two rows. The second row's id has a colon in it.
    sales: await all("SELECT COALESCE(s.source, 'other') AS name, COUNT(*) AS n FROM access a LEFT JOIN user_source s ON s.user_id = a.user_id WHERE a.started_at >= ? AND a.live = ? AND instr(a.source, ':') = 0 GROUP BY 1", start, live),
    list: (await env.DB.prepare('SELECT COUNT(confirmed_at) AS joined, COUNT(*) - COUNT(confirmed_at) AS waiting FROM subscribers').first()),
    capped: (full?.hits || 0) >= (Number(env.STATS_A_DAY) || 8000) });
}
async function newsList(req, env) {
  const user = await owner(req, env, 60 * MIN);
  const rows = (await env.DB.prepare('SELECT id, email, source, confirmed_at FROM subscribers WHERE confirmed_at IS NOT NULL ORDER BY confirmed_at').all()).results;
  await audit(env, user.id, 'list_downloaded', String(rows.length)).run();
  return send({ list: rows.map((x) => ({ email: x.email, joined: day(x.confirmed_at), source: x.source, unsubscribe: `${env.SITE}/#/email/off/${x.id}` })) });
}

/* ---------- Access ---------- */
/** Test purchases never open anything once the site takes real money. */
const liveMode = (env) => env.LIVE === 'yes' ? 1 : 0;
const activeAccess = async (env, id) => (await env.DB.prepare(
  'SELECT exam, plan, ends_at, renews FROM access WHERE user_id = ? AND active = 1 AND live = ? AND (ends_at IS NULL OR ends_at > ?)').bind(id, liveMode(env), now()).all()).results;
/** The subscription Stripe may still charge for, even if a payment failed and access is paused. */
const renewing = (env, id) => env.DB.prepare('SELECT source, plan FROM access WHERE user_id = ? AND renews = 1 AND live = ?').bind(id, liveMode(env)).first();

async function me(req, env) {
  const user = await whoami(req, env, false);
  if (!user) return send({ signedIn: false, ...(env.TURNSTILE_SITE_KEY ? { humanKey: env.TURNSTILE_SITE_KEY } : {}) });
  const list = await activeAccess(env, user.id);
  return send({ signedIn: true, email: user.email, access: list.map((a) => ({ exam: a.exam, plan: a.plan, endsAt: a.ends_at, renews: !!a.renews })), canManageBilling: !!user.stripe_customer, canCancel: !!await renewing(env, user.id),
    news: !!await env.DB.prepare('SELECT id FROM subscribers WHERE email = ? AND confirmed_at IS NOT NULL').bind(user.email).first(), ...(isOwner(env, user) ? { owner: true } : {}) });
}

async function bank(req, env, exam) {
  const user = await whoami(req, env);
  if (!openable(env).includes(exam)) throw new Stop(404, 'Not found.');
  if (!(await activeAccess(env, user.id)).some((a) => a.exam === 'all' || a.exam === exam)) throw new Stop(403, 'This exam is not in your plan.');
  await limit(env, 'bank:' + user.id, 30, 60 * MIN);
  await limit(env, 'bank-day:' + user.id, BANKS_A_DAY, DAY); // Plenty for studying, and far too few for a shared login.
  const parts = (await env.DB.prepare('SELECT body FROM banks WHERE exam = ? ORDER BY part').bind(exam).all()).results;
  if (!parts.length) throw new Error('no bank loaded for ' + exam);
  await audit(env, user.id, 'bank_opened', exam).run(); // So a leaked copy can be traced.
  // Each part is a JSON list. Joining the text avoids parsing about 1,000 questions on every request (free plan: 10 ms of CPU).
  return sendText('[' + parts.map((p) => p.body.slice(1, -1)).join(',') + ']');
}

/* ---------- Payments ---------- */
const sellable = (env) => String(env.EXAMS || '').split(',').filter(Boolean);
/** An exam that leaves the shop moves to PAST_EXAMS, so people who bought it keep it. */
const openable = (env) => [...sellable(env), ...String(env.PAST_EXAMS || '').split(',').filter(Boolean)];

async function stripe(env, path, fields, idem, method = 'POST') {
  const r = await reach((env.STRIPE_API || 'https://api.stripe.com') + '/v1/' + path, { method,
    headers: { Authorization: 'Bearer ' + env.STRIPE_SECRET_KEY, 'Content-Type': 'application/x-www-form-urlencoded', ...(idem ? { 'Idempotency-Key': idem } : {}) },
    ...(method === 'POST' ? { body: new URLSearchParams(fields || {}) } : {}) }).catch((e) => {
    console.error('stripe ' + path.split('/')[0] + ': ' + e.message);
    throw new Stop(503, 'Stripe, our payment company, isn\'t answering right now. Wait a minute, then try again.');
  });
  const data = await r.json().catch(() => null);
  if (!r.ok || !data) throw Object.assign(new Error('stripe ' + path.split('/')[0] + ' answered ' + r.status + ' ' + (data?.error?.code || '')), { code: data?.error?.code });
  return data;
}
/** Stops all future charges now. Safe to repeat. Answers false if it had ended before. */
async function endSubscription(env, id) {
  const path = 'subscriptions/' + encodeURIComponent(id);
  try { await stripe(env, path, null, null, 'DELETE'); return true; }
  catch (e) {
    if (e instanceof Stop) throw e; // Stripe didn't answer.
    if (e.code === 'resource_missing' || /^(canceled|incomplete_expired)$/.test((await stripe(env, path, null, null, 'GET')).status)) return false;
    throw e;
  }
}
/** Canceled "at the end of the period" while a payment is failing: Stripe would go on trying the card, so it has to end now. */
const stillTrying = (s) => /^(past_due|unpaid)$/.test(s.status) && !!(s.cancel_at_period_end || s.cancel_at);

/** Ends subscriptions that won't renew but aren't closed in Stripe yet, such as one canceled after a failed payment. Stripe could still try the card for those. */
async function endLeftovers(env, user) {
  const old = (await env.DB.prepare("SELECT source FROM access WHERE user_id = ? AND exam = 'all' AND renews = 0 AND closed = 0 AND live = ?").bind(user, liveMode(env)).all()).results;
  await Promise.all(old.map((a) => endSubscription(env, a.source)));
}

/* Only one checkout page can be open per customer, so nobody can pay twice from two tabs or pay after deleting the account.
   The lock lasts 2 minutes. The calls to Stripe inside it take 72 seconds at most, so it can't run out while they're still going. */
async function holdCheckout(env, id) {
  const row = await env.DB.prepare('UPDATE users SET checkout_lock = ?1 WHERE id = ?2 AND (checkout_lock IS NULL OR checkout_lock < ?1 - 120) RETURNING open_checkout').bind(now(), id).first();
  if (!row) throw new Stop(409, 'Another checkout is opening. Wait two minutes, then try again.');
  return row.open_checkout;
}
const releaseCheckout = (env, id) => env.DB.prepare('UPDATE users SET checkout_lock = NULL WHERE id = ?').bind(id).run();
async function closeCheckout(env, session) {
  if (!session) return;
  const path = 'checkout/sessions/' + encodeURIComponent(session);
  try { await stripe(env, path + '/expire', {}); return; } catch { /* It may have ended already. Look before going on. */ }
  const s = await stripe(env, path, null, null, 'GET').catch((e) => { if (e.code === 'resource_missing') return { status: 'expired' }; throw e; });
  if (s.status === 'expired') return;
  const sub = typeof s.subscription === 'string' ? s.subscription : s.subscription?.id;
  if (s.status === 'complete' && await env.DB.prepare('SELECT source FROM access WHERE source IN (?, ?)').bind(session, sub || session).first()) return;
  throw new Stop(409, 'Your last payment is still being processed. Wait a minute, then reload this page.');
}

async function checkout(req, env) {
  const user = await whoami(req, env), body = await readJSON(req), plan = body.plan;
  // The browser may name a plan and an exam. Prices and quantity come only from the server.
  if (typeof plan !== 'string' || !Object.hasOwn(PLANS, plan)) throw new Stop(400, 'Pick a plan.');
  const once = plan === 'single' || plan === 'bundle', exam = plan === 'single' ? body.exam : plan === 'bundle' ? BUNDLE.id : 'all';
  const covers = plan === 'bundle' ? BUNDLE.exams : [exam];
  if (once && !covers.every((x) => sellable(env).includes(x))) throw new Stop(400, 'Pick an exam that is on sale.');
  const owned = async () => { const has = await activeAccess(env, user.id); return covers.filter((x) => has.some((a) => a.exam === 'all' || a.exam === x)).length; };
  const refuseOwned = (n) => { if (n) throw new Stop(409, n < covers.length ? 'You already have one of these exams. Buy the other one on its own.' : 'You already have this.'); };
  refuseOwned(await owned());
  if (!once && await renewing(env, user.id)) throw new Stop(409, 'You already have a subscription, but a payment didn\'t go through. Open Your account and choose Manage billing to fix it.');
  // A subscription needs a clear yes to the renewal terms. Stripe keeps that yes with the subscription, as proof.
  if (!once && body.agreed !== true) throw new Stop(400, 'Check the box to agree to the renewal terms.');
  await limit(env, 'checkout:' + user.id, 10, 60 * MIN);
  const open = await holdCheckout(env, user.id);
  try {
    await closeCheckout(env, open);
    // Look again: a payment may have arrived while the old page was closing.
    refuseOwned(await owned());
    if (!once && await renewing(env, user.id)) throw new Stop(409, 'You already have this.');
    await endLeftovers(env, user.id);
    let customer = user.stripe_customer;
    if (!customer) {
      // The key stops a second customer after a lost answer. It changes every 10 minutes, because Stripe repeats a saved error for the same key for a day.
      customer = (await stripe(env, 'customers', { email: user.email, 'metadata[user_id]': user.id }, 'customer-' + user.id + '-' + Math.floor(now() / 600))).id;
      await env.DB.prepare('UPDATE users SET stripe_customer = ? WHERE id = ?').bind(customer, user.id).run();
    }
    const f = { mode: once ? 'payment' : 'subscription', customer, client_reference_id: user.id, expires_at: String(now() + 31 * MIN), // Stripe's shortest is 30 minutes.
      'line_items[0][price]': env[PLANS[plan]], 'line_items[0][quantity]': '1',
      'metadata[user_id]': user.id, 'metadata[exam]': exam, 'metadata[plan]': plan,
      success_url: env.SITE + '/#/account?paid=check', cancel_url: env.SITE + '/#/pricing',
      allow_promotion_codes: 'true' }; // Stripe checks the code and works out the discount. The codes are made in Stripe and never appear here or in app.js.
    if (once) f['payment_intent_data[metadata][plan]'] = 'single'; // Refunds can then tell a one-time purchase from a subscription.
    else {
      const p = RENEWS[plan], terms = `${p.price} is charged today and every ${p.every} until you cancel, plus sales tax where it applies. A promo code lowers only the first payment.`;
      f['subscription_data[metadata][user_id]'] = user.id; f['subscription_data[metadata][plan]'] = plan;
      f['subscription_data[metadata][agreed_at]'] = new Date().toISOString(); f['subscription_data[metadata][agreed_to]'] = terms;
      f['custom_text[submit][message]'] = terms + ' You can cancel online at any time from Your account.';
    }
    if (env.STRIPE_TAX === 'on') Object.assign(f, { 'automatic_tax[enabled]': 'true', 'customer_update[address]': 'auto', billing_address_collection: 'required' }); // Stripe works out sales tax.
    const s = await stripe(env, 'checkout/sessions', f);
    await env.DB.batch([env.DB.prepare('UPDATE users SET open_checkout = ? WHERE id = ?').bind(s.id, user.id), audit(env, user.id, 'checkout_started', plan + ' ' + exam)]);
    return send({ url: s.url });
  } finally { await releaseCheckout(env, user.id); }
}

async function portal(req, env) {
  const user = await whoami(req, env);
  if (!user.stripe_customer) throw new Stop(400, 'There is nothing to manage yet.');
  await limit(env, 'portal:' + user.id, 20, 60 * MIN);
  return send({ url: (await stripe(env, 'billing_portal/sessions', { customer: user.stripe_customer, return_url: env.SITE + '/#/account' })).url });
}
/** Opens Stripe's cancel page for this customer's own subscription. The subscription comes from the database, never the browser. */
async function cancel(req, env) {
  const user = await whoami(req, env), sub = await renewing(env, user.id);
  if (!sub || !user.stripe_customer) throw new Stop(400, 'You don\'t have a subscription to cancel.');
  await limit(env, 'portal:' + user.id, 20, 60 * MIN);
  return send({ url: (await stripe(env, 'billing_portal/sessions', { customer: user.stripe_customer, return_url: env.SITE + '/#/account',
    'flow_data[type]': 'subscription_cancel', 'flow_data[subscription_cancel][subscription]': sub.source })).url });
}

/* ---------- Emails about subscriptions ----------
   Right after joining: the price, the renewal terms and how to cancel.
   Yearly plans: a reminder about 30 days before each renewal (North Carolina G.S. 75-41 asks for 15 to 45 days).
   Monthly plans: a reminder once a year. */
const longDate = (t) => new Date(t * 1000).toLocaleDateString('en-US', { timeZone: 'America/New_York', year: 'numeric', month: 'long', day: 'numeric' });
function subscriptionEmail(env, m) {
  const p = RENEWS[m.plan], date = longDate(m.ends_at - DAY);
  const how = `To cancel, sign in at ${env.SITE}/#/account and choose Cancel subscription. You keep access until the end of the time you've paid for, and your card isn't charged again.`;
  const foot = `Terms of use: ${env.SITE}/#/terms` + (env.SUPPORT_EMAIL ? `\nQuestions? Write to ${env.SUPPORT_EMAIL}` : '');
  if (m.kind === 'start') return ['Your CertTailor plan and how to cancel',
    `Your CertTailor plan has started.\n\nPlan: ${p.name}\nPrice: ${p.price} every ${p.every}, until you cancel, plus sales tax where it applies\nNext charge: ${date}\n\nYour plan renews automatically. ${how}\n\n${foot}`];
  if (m.kind === 'renewal') return [`Your CertTailor plan renews on ${date}`,
    `Your CertTailor plan (${p.name}) will renew automatically on ${date} unless you cancel before then.\n\nWe'll charge your card ${p.price} for the next ${p.every}, plus sales tax where it applies.\n\n${how}\n\n${foot}`];
  return ['A yearly reminder about your CertTailor plan',
    `You have a CertTailor plan that renews automatically.\n\nPlan: ${p.name}\nPrice: ${p.price} every ${p.every}, until you cancel, plus sales tax where it applies\nNext charge: ${date}\n\n${how}\n\n${foot}`];
}
/** An email counts as sent only after the provider takes it. A failed one is tried again after 1 hour, then 2, up to once a day, and never holds up the others. */
async function sendSubscriptionEmails(env) {
  const due = 'sent_at IS NULL AND tries < 40 AND (claimed_at IS NULL OR claimed_at <= ?1 - 3600 * MIN(tries, 24))', t = now();
  const list = (await env.DB.prepare(`SELECT e.id, e.kind, u.email, a.plan, a.ends_at FROM emails e JOIN users u ON u.id = e.user_id JOIN access a ON a.source = e.source
    WHERE ${due} AND a.active = 1 AND a.renews = 1 ORDER BY e.tries, e.rowid LIMIT 10`).bind(t).all()).results;
  for (const m of list) {
    // Claim it first, so two runs at once can't send the same email twice.
    if (!await env.DB.prepare(`UPDATE emails SET claimed_at = ?1, tries = tries + 1 WHERE id = ?2 AND ${due} RETURNING id`).bind(t, m.id).first()) continue;
    try { await sendEmail(env, m.email, ...subscriptionEmail(env, m), m.id); }
    catch (e) { console.error('subscription email: ' + e.message); continue; }
    await env.DB.prepare('UPDATE emails SET sent_at = ? WHERE id = ?').bind(now(), m.id).run();
  }
}
const queueReminders = (env, t) => [
  // ends_at has one spare day in it. This finds yearly plans that renew 16 to 31 days from now.
  env.DB.prepare(`INSERT OR IGNORE INTO emails (id, user_id, source, kind) SELECT 'renewal:' || source || ':' || ends_at, user_id, source, 'renewal' FROM access
    WHERE plan = 'yearly' AND active = 1 AND renews = 1 AND ends_at BETWEEN ? AND ?`).bind(t + 17 * DAY, t + 32 * DAY),
  // The database divides with decimals, so CAST keeps the year number whole. Without it every hour would look like a new year.
  env.DB.prepare(`INSERT OR IGNORE INTO emails (id, user_id, source, kind) SELECT 'yearly:' || source || ':' || CAST((?1 - started_at) / ?2 AS INTEGER), user_id, source, 'yearly' FROM access
    WHERE plan = 'monthly' AND active = 1 AND renews = 1 AND ?1 - started_at >= ?2`).bind(t, 360 * DAY),
];

/** Read before the message itself, so junk without a fresh signature is dropped before the server does any work on it. */
function stripeSignature(req) {
  const pairs = (req.headers.get('Stripe-Signature') || '').split(',').map((x) => x.trim().split('='));
  const t = pairs.find((p) => p[0] === 't')?.[1], sigs = pairs.filter((p) => p[0] === 'v1').map((p) => p[1] || '');
  if (!/^\d+$/.test(t || '') || Math.abs(now() - Number(t)) > 5 * MIN) throw new Stop(400, 'Bad signature.');
  if (!sigs.length || sigs.length > 10) throw new Stop(400, 'Bad signature.');
  return { t, sigs };
}
async function verifyStripe(env, { t, sigs }, text) {
  const want = await hmac(env.STRIPE_WEBHOOK_SECRET, t + '.' + text);
  if (!sigs.some((s) => same(s, want))) throw new Stop(400, 'Bad signature.');
}

/* Stripe can deliver events out of order, and its times are whole seconds. On a tie (?11) the first message never
   overwrites a newer one, or a customer who just paid could be locked out. A deleted subscription (?12) is closed for good. */
const UPSERT = `INSERT INTO access (source, user_id, exam, plan, active, ends_at, payment_intent, event_at, renews, started_at, closed, live)
  SELECT ?1, id, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?12, ?13 FROM users WHERE id = ?2
  ON CONFLICT(source) DO UPDATE SET active = ?5, ends_at = ?6, event_at = ?8, renews = ?9, closed = ?12
  WHERE access.closed = 0 AND (?12 = 1 OR excluded.event_at > access.event_at OR (excluded.event_at = access.event_at AND ?11 = 1)) AND access.user_id = ?2`;
const BLOCKED = 'EXISTS (SELECT 1 FROM returned_payments r WHERE r.payment_intent = access.payment_intent AND r.open = 1)';

/** A refund or dispute on a subscription charge ends that subscription in Stripe. Its 'deleted' event then ends access. */
async function endPaidSubscription(env, charge, from, at) {
  if (!charge?.customer || charge.metadata?.plan === 'single') return null;
  const customer = typeof charge.customer === 'string' ? charge.customer : charge.customer.id;
  const user = await env.DB.prepare('SELECT id FROM users WHERE stripe_customer = ?').bind(customer).first();
  if (!user) return null; // Not our customer, or the account is deleted.
  // A closed subscription can't own a payment made after it closed.
  const all = (await env.DB.prepare("SELECT source, closed, started_at FROM access WHERE user_id = ? AND exam = 'all' AND live = ? AND (closed = 0 OR event_at >= ?)")
    .bind(user.id, liveMode(env), charge.created || 0).all()).results;
  // The subscription's own message is still on its way. An error makes Stripe send this one again later. After a day, the owner is told instead.
  if (!all.length && at > now() - DAY) throw new Error(from + ' came before its subscription');
  const open = all.filter((a) => !a.closed && a.started_at <= (charge.created || now()) + 5 * MIN);
  if (open.length === 1) { await endSubscription(env, open[0].source); return null; }
  if (all.length && !open.length) return null; // It already ended.
  return ['A ' + from + ' needs a look', `Stripe reported a ${from}, and this customer has ${open.length ? 'more than one subscription' : 'no subscription that we know of'}, so nothing was canceled.\n\nStripe customer: ${customer}\n\nOpen the customer in Stripe and cancel the right subscription.`];
}

async function webhook(req, env) {
  const signature = stripeSignature(req), text = await readText(req, MAX_WEBHOOK);
  await verifyStripe(env, signature, text);
  const ev = JSON.parse(text), o = ev.data?.object || {}, meta = o.metadata || {}, live = liveMode(env);
  if (!!ev.livemode !== (live === 1)) throw new Stop(400, 'Wrong mode.');
  if (await env.DB.prepare('SELECT id FROM stripe_events WHERE id = ?').bind(ev.id).first()) return send({ ok: true, repeat: true });
  const work = [env.DB.prepare('INSERT INTO stripe_events (id, type, received_at) VALUES (?, ?, ?)').bind(ev.id, ev.type, now())];
  const known = async () => !!await env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(meta.user_id || '').first();
  let notice = null; // Sent to the owner after the event is saved.
  const bought = meta.plan === 'single' ? [meta.exam] : meta.plan === 'bundle' && meta.exam === BUNDLE.id ? BUNDLE.exams : [];
  // Calls to Stripe come before the save. If one fails, the answer is an error and Stripe sends the event again.

  if ((ev.type === 'checkout.session.completed' || ev.type === 'checkout.session.async_payment_succeeded')
      && o.mode === 'payment' && o.payment_status === 'paid' && bought.length && bought.every((x) => openable(env).includes(x))) {
    if (await known()) bought.forEach((exam, i) => { // The first row keeps the checkout's own id, which closeCheckout() looks for.
      const source = i ? o.id + ':' + exam : o.id;
      work.push(env.DB.prepare(UPSERT).bind(source, meta.user_id, exam, 'single', 1, null, o.payment_intent || null, ev.created, 0, ev.created, 0, 0, live),
        env.DB.prepare(`UPDATE access SET active = 0 WHERE source = ? AND ${BLOCKED}`).bind(source), // The refund may arrive before the purchase.
        audit(env, meta.user_id, 'access_granted', meta.plan + ' ' + exam));
    });
    else { work.push(audit(env, null, 'paid_without_account', meta.plan + ' ' + meta.exam));
      notice = ['Refund a payment', `Someone made a one-time purchase after deleting their account, so they got nothing.\n\nPayment: ${o.payment_intent}\n\nOpen it in Stripe and refund it.`]; }
  } else if (ev.type === 'checkout.session.async_payment_failed') {
    work.push(env.DB.prepare('UPDATE users SET open_checkout = NULL WHERE open_checkout = ?').bind(o.id || ''));
  } else if (/^customer\.subscription\.(created|updated|deleted)$/.test(ev.type) && (meta.plan === 'monthly' || meta.plan === 'yearly')) {
    const gone = ev.type === 'customer.subscription.deleted', first = ev.type === 'customer.subscription.created';
    const ends = Math.max(0, o.current_period_end || 0, ...(o.items?.data || []).map((i) => i.current_period_end || 0));
    const on = !gone && (o.status === 'active' || o.status === 'trialing') && ends > 0;
    const stops = gone || o.cancel_at_period_end || o.cancel_at;
    const renews = !stops && ['active', 'trialing', 'past_due', 'unpaid'].includes(o.status);
    const had = await env.DB.prepare('SELECT closed, event_at FROM access WHERE source = ?').bind(o.id).first();
    if (!gone && had && (had.closed || had.event_at > ev.created)) work.push(audit(env, meta.user_id, 'late_message', meta.plan + ' ' + o.status)); // It ended or changed since, so this says nothing new.
    else if (await known()) {
      // Messages can be hours late, so its state is read again before it's ended. Stripe then sends 'deleted'.
      if (!gone && stillTrying(o) && stillTrying(await stripe(env, 'subscriptions/' + encodeURIComponent(o.id), null, null, 'GET'))) await endSubscription(env, o.id);
      // Until the first payment goes through nothing is saved. A saved row would let the customer pay twice, or count as a second subscription later.
      if (!gone && /^incomplete/.test(o.status)) work.push(env.DB.prepare('UPDATE access SET active = 0, renews = 0, event_at = ?1 WHERE source = ?2 AND event_at < ?1').bind(ev.created, o.id));
      // One extra day, so a renewal that arrives a little late doesn't lock anyone out.
      else work.push(env.DB.prepare(UPSERT).bind(o.id, meta.user_id, 'all', meta.plan, on ? 1 : 0, ends + DAY, null, ev.created, renews ? 1 : 0, o.start_date || ev.created, first ? 0 : 1, gone ? 1 : 0, live));
      work.push(audit(env, meta.user_id, on ? 'access_granted' : 'access_ended', meta.plan + ' ' + o.status));
      if (on && renews) {
        work.push(env.DB.prepare("INSERT OR IGNORE INTO emails (id, user_id, source, kind) SELECT 'start:' || ?1, id, ?1, 'start' FROM users WHERE id = ?2").bind(o.id, meta.user_id));
        if (await env.DB.prepare('SELECT source FROM access WHERE user_id = ? AND renews = 1 AND live = ? AND source <> ?').bind(meta.user_id, live, o.id).first())
          notice = ['A customer has two subscriptions', `One customer now has two subscriptions that both renew.\n\nNewest: ${o.id}\n\nOpen it in Stripe, cancel the extra one and refund it.`];
      }
    } else if (!gone && !['canceled', 'incomplete_expired'].includes(o.status) && await endSubscription(env, o.id)) { // Nobody could use or cancel it, so stop the charges.
      work.push(audit(env, null, 'paid_without_account', meta.plan));
      notice = ['Refund a payment', `Someone started a subscription after deleting their account. It's canceled now, so they won't be charged again.\n\nSubscription: ${o.id}\n\nOpen it in Stripe and refund any payment.`];
    }
  } else if (ev.type === 'charge.refunded' && o.refunded === true) {
    if (o.payment_intent) work.push(env.DB.prepare('INSERT OR IGNORE INTO returned_payments (id, payment_intent, open) VALUES (?, ?, 1)').bind('refund:' + o.payment_intent, o.payment_intent));
    if (!await singlePayment(env, o.payment_intent)) notice = await endPaidSubscription(env, o, 'refund', ev.created);
  } else if (/^charge\.dispute\.(created|funds_withdrawn|funds_reinstated|closed)$/.test(ev.type) && !String(o.status).startsWith('warning_') && o.payment_intent) {
    // 'warning' means the bank only asked a question. Winning the dispute gives access back, unless the payment was also refunded.
    const won = ev.type === 'charge.dispute.funds_reinstated' || o.status === 'won', id = 'dispute:' + (o.id || o.payment_intent);
    work.push(env.DB.prepare(`INSERT INTO returned_payments (id, payment_intent, open) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET open = 0 WHERE ?3 = 0`).bind(id, o.payment_intent, won ? 0 : 1));
    if (won) {
      work.push(env.DB.prepare(`UPDATE access SET active = 1 WHERE payment_intent = ? AND plan = 'single' AND NOT ${BLOCKED}`).bind(o.payment_intent), audit(env, null, 'access_restored', ev.type));
      if (ev.type === 'charge.dispute.closed' && !await singlePayment(env, o.payment_intent))
        notice = ['You won a dispute, but the customer has no access', `The bank decided a dispute in your favor, so you keep the payment. The customer's plan was canceled when the dispute opened, and winning doesn't bring it back.\n\nPayment: ${o.payment_intent}\n\nOpen it in Stripe and decide whether to write to the customer.`];
    }
    else if (o.charge && !await singlePayment(env, o.payment_intent)) {
      const charge = typeof o.charge === 'string' ? await stripe(env, 'charges/' + encodeURIComponent(o.charge), null, null, 'GET') : o.charge;
      notice = await endPaidSubscription(env, charge, 'dispute', ev.created);
    }
  }
  if (o.payment_intent && /^charge\./.test(ev.type) && work.length > 1)
    work.push(env.DB.prepare(`UPDATE access SET active = 0 WHERE payment_intent = ? AND ${BLOCKED}`).bind(o.payment_intent), audit(env, null, 'payment_returned', ev.type));
  if (notice) work.push(audit(env, null, 'owner_notice', JSON.stringify(notice)));
  try { await env.DB.batch(work); } // All or nothing. A repeated event fails on its id and changes nothing.
  catch (e) { if (/UNIQUE constraint failed: stripe_events\.id/.test(String(e))) return send({ ok: true, repeat: true }); throw e; }
  if (notice) await sendNotices(env).catch((e) => console.error('notices: ' + e.message));
  if (/^customer\.subscription\./.test(ev.type)) await sendSubscriptionEmails(env).catch((e) => console.error('subscription emails: ' + e.message)); // Never fails the payment.
  return send({ ok: true });
}
const singlePayment = (env, payment) => env.DB.prepare("SELECT source FROM access WHERE payment_intent = ? AND plan = 'single'").bind(payment || '').first();

/* ---------- Account ---------- */
async function logout(req, env, everywhere) {
  const user = await whoami(req, env);
  await env.DB.prepare(everywhere ? 'DELETE FROM sessions WHERE user_id = ?' : 'DELETE FROM sessions WHERE token_hash = ?').bind(everywhere ? user.id : user.session).run();
  return send({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
}
async function deleteAccount(req, env) {
  const user = await whoami(req, env);
  if ((await readJSON(req)).confirm !== user.email) throw new Stop(400, 'Type your email address to confirm.');
  // This can't be undone, so an old session left open on a shared or stolen device isn't enough.
  if (user.signed_in < now() - 60 * MIN) throw new Stop(403, 'To protect your account, sign out and sign in again first. Then you have an hour to delete it.');
  await limit(env, 'delete:' + user.id, 10, 60 * MIN);
  const open = await holdCheckout(env, user.id);
  try {
    await closeCheckout(env, open); // Or an open checkout page could still be paid after the account is gone.
    if (await renewing(env, user.id)) throw new Stop(409, 'Cancel your subscription first, so you are not charged again. Then you can delete your account.');
    await endLeftovers(env, user.id);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id),
      env.DB.prepare('DELETE FROM emails WHERE user_id = ?').bind(user.id),
      env.DB.prepare('DELETE FROM access WHERE user_id = ?').bind(user.id),
      env.DB.prepare('DELETE FROM login_codes WHERE email = ?').bind(user.email),
      env.DB.prepare('DELETE FROM subscribers WHERE email = ?').bind(user.email),
      env.DB.prepare('DELETE FROM user_source WHERE user_id = ?').bind(user.id),
      env.DB.prepare('UPDATE audit_log SET user_id = NULL WHERE user_id = ?').bind(user.id),
      env.DB.prepare('DELETE FROM users WHERE id = ?').bind(user.id),
    ]);
  } finally { await releaseCheckout(env, user.id); }
  return send({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
}

/* ---------- Watching for attacks ----------
   Every hour the server reads its own counters and emails the owner when something looks wrong. Each warning goes out once a day at most.
   It adds no writes during an attack, because the limits above already keep the counts. */
/** Compares Stripe's list of paid checkouts with ours. It also shows that our Stripe key still works. */
async function watchPayments(env, t) {
  let list;
  try { list = (await stripe(env, `checkout/sessions?status=complete&limit=100&created[gte]=${t - 3 * DAY}`, null, null, 'GET')).data; }
  catch (e) {
    if (e instanceof Stop) return; // Stripe didn't answer in time. The next hour looks again.
    return warnOwner(env, 'stripe', t + DAY, 'Stripe is refusing the site', `The site asked Stripe for its latest payments and was refused, so buying probably doesn't work.\n\nReason: ${e.message}\n\nWhat to do: docs/incident-plan.md, part 11.`);
  }
  // Someone can take 31 minutes to pay, and Stripe's message can take a little longer.
  for (const s of list.filter((x) => x.payment_status !== 'unpaid' && x.created < t - 60 * MIN && x.metadata?.user_id)) {
    const sub = typeof s.subscription === 'string' ? s.subscription : s.subscription?.id;
    if (await env.DB.prepare('SELECT source FROM access WHERE source IN (?, ?)').bind(s.id, sub || s.id).first() || !await env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(s.metadata.user_id).first()) continue;
    await warnOwner(env, 'paid:' + s.id, t + 4 * DAY, 'Someone paid but has no access', `A checkout was paid over an hour ago, and the site never opened the exam. Stripe's messages to the site may be switched off or failing.\n\nCheckout: ${s.id}\n\nWhat to do: docs/incident-plan.md, part 11.`);
  }
}
const MANY_WRONG_CODES = 100, MANY_CODES = 70; // Resend's free plan sends 100 emails a day, and each code is one, used or not.
async function watchForAttacks(env, t) {
  const warn = (key, subject, text) => warnOwner(env, key, t + DAY, subject, text);
  try { checkSetup(env); } catch (e) { await warn('setup', 'The site is refusing to run', `The server found a problem with its own settings and turned itself off to be safe.\n\nReason: ${e.message}\n\nIf you just changed a key, enter it again with set-keys.ps1.`); }
  const tries = (await env.DB.prepare("SELECT hits FROM rate_limits WHERE key = 'wrong-day' AND resets_at > ?").bind(t).first())?.hits || 0;
  if (tries >= MANY_WRONG_CODES) await warn('codes', 'Many wrong sign-in codes', `At least ${tries} wrong sign-in codes were entered in the last day. The limits are blocking them, and nobody gets in without the right code.\n\nWhat to do: docs/incident-plan.md, part 2.`);
  const day = await env.DB.prepare("SELECT hits, resets_at FROM rate_limits WHERE key = 'codes-day' AND resets_at > ?").bind(t).first();
  if (day?.hits >= MANY_CODES) await warnManyCodes(env, day.resets_at); // A second chance, if the warning from startLogin() couldn't be sent.
  const heavy = (await env.DB.prepare(`SELECT u.id, u.email FROM rate_limits r JOIN users u ON r.key = 'bank-day:' || u.id WHERE r.hits >= ?1 AND r.resets_at > ?2
    AND NOT EXISTS (SELECT 1 FROM rate_limits told WHERE told.key = 'told:bank:' || u.id AND told.resets_at > ?2) LIMIT 5`).bind(BANKS_A_DAY, t).all()).results;
  for (const u of heavy) await warn('bank:' + u.id, 'One account hit the daily download limit', `This account opened question banks ${BANKS_A_DAY} times in a day. That is far more than studying needs, so it may be shared or copying questions.\n\nAccount: ${u.email}\n\nWhat to do: docs/incident-plan.md, part 3.`);
}

/* ---------- Routing ---------- */
function checkSetup(env) {
  const missing = SECRETS.filter((k) => !env[k]);
  if (missing.length || String(env.HASH_KEY).length < 32) throw new Error('setup: missing or short ' + (missing.join(', ') || 'HASH_KEY'));
  if (!isLocal(env) && (env.DEV_MAILBOX || env.STRIPE_API || !/^https:\/\//.test(env.SITE || '') || !env.EMAIL_API_KEY)) throw new Error('setup: test settings on the live site');
  // Stripe's test cards are public. An open test site would give every paid question away.
  if (env.LIVE !== 'yes' && env.TESTERS === '*' && !isLocal(env) && !/\.test$/.test(env.SITE)) throw new Error('setup: a test site must name its testers');
  if (!isLocal(env) && !/^whsec_/.test(env.STRIPE_WEBHOOK_SECRET)) throw new Error('setup: that is not a Stripe webhook secret');
  if (env.LIVE === 'yes' && !(env.TURNSTILE_SECRET && env.TURNSTILE_SITE_KEY)) throw new Error('setup: the human check is missing');
  if ((env.LIVE === 'yes') !== /^(sk|rk)_live_/.test(env.STRIPE_SECRET_KEY)) throw new Error('setup: LIVE does not match the Stripe key');
}

async function route(req, env, ctx) {
  const path = new URL(req.url).pathname, is = (m, p) => req.method === m && path === p;
  if (is('POST', '/api/stripe/webhook')) return webhook(req, env);
  // Every other change must come from our own pages. This stops cross-site request forgery.
  if (req.method !== 'GET' && req.headers.get('Origin') !== env.SITE) throw new Stop(403, 'Not allowed.');
  // Browsers say where a request came from. Reads from any other site are refused too, before the database is touched.
  const from = req.headers.get('Sec-Fetch-Site');
  if (from && from !== 'same-origin' && from !== 'none') throw new Stop(403, 'Not allowed.');
  // Cloudflare counts requests per address before they reach the database, so a flood can't use up its daily reads.
  if (env.FLOOD && !(await env.FLOOD.limit({ key: clientIP(req) })).success) throw new Stop(429, 'Too many requests. Wait a minute, then try again.', { 'Retry-After': '60' });
  if (is('GET', '/api/me')) return me(req, env);
  if (is('POST', '/api/login/start')) return startLogin(req, env, ctx);
  if (is('POST', '/api/login/finish')) return finishLogin(req, env);
  if (is('POST', '/api/logout')) return logout(req, env, false);
  if (is('POST', '/api/logout-everywhere')) return logout(req, env, true);
  if (is('POST', '/api/account/delete')) return deleteAccount(req, env);
  if (is('POST', '/api/checkout')) return checkout(req, env);
  if (is('POST', '/api/portal')) return portal(req, env);
  if (is('POST', '/api/cancel')) return cancel(req, env);
  if (is('POST', '/api/news/join')) return joinNews(req, env, ctx);
  if (is('POST', '/api/news/confirm')) return confirmNews(req, env);
  if (is('POST', '/api/news/off')) return leaveNews(req, env);
  if (is('POST', '/api/news/mine')) return myNews(req, env);
  if (is('POST', '/api/visit')) return countVisit(req, env);
  if (is('GET', '/api/stats')) return stats(req, env);
  if (is('GET', '/api/stats/list')) return newsList(req, env);
  const b = req.method === 'GET' && path.match(/^\/api\/bank\/([a-z0-9-]{1,40})$/);
  if (b) return bank(req, env, b[1]);
  throw new Stop(404, 'Not found.');
}

export default {
  async fetch(req, env, ctx) {
    if (!new URL(req.url).pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try { checkSetup(env); return await route(req, env, ctx); }
    catch (e) {
      if (e instanceof Stop) return send({ error: e.message }, e.status, e.headers);
      console.error(e.message); // Details stay in the server log and never reach the visitor.
      const path = new URL(req.url).pathname; // A settings problem has its own warning, from the hourly job.
      if (!String(e.message).startsWith('setup:')) await onTheSide(ctx, warnOwner(env, 'error:' + path, now() + DAY, 'A page showed an error', `A customer saw "Something went wrong on our side".\n\nWhere: ${path}\nReason: ${e.message}\n\nThis is sent once a day for each place. What to do: docs/incident-plan.md, part 12.`));
      return send({ error: 'Something went wrong on our side. Try again in a minute.' }, 500);
    }
  },
  /** Every hour: look for attacks, delete anything that has expired, then send renewal reminders. */
  async scheduled(_event, env) {
    const t = now();
    await watchForAttacks(env, t).catch((e) => console.error('watch: ' + e.message)); // Before the counters are cleared, and never in the way of the rest.
    await sendNotices(env).catch((e) => console.error('notices: ' + e.message));
    await watchPayments(env, t).catch((e) => console.error('payments: ' + e.message));
    await env.DB.batch([
      env.DB.prepare("INSERT INTO rate_limits (key, hits, resets_at) VALUES ('hourly', 1, ?1) ON CONFLICT(key) DO UPDATE SET resets_at = ?1").bind(t + 180 * MIN),
      env.DB.prepare('DELETE FROM login_codes WHERE expires_at <= ?').bind(t),
      env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(t),
      env.DB.prepare('DELETE FROM rate_limits WHERE resets_at <= ?').bind(t),
      // Rows are in order of time, so this stops reading at the first one that is young enough.
      env.DB.prepare('DELETE FROM audit_log WHERE id < COALESCE((SELECT id FROM audit_log WHERE at > ?1 ORDER BY id LIMIT 1), 1e15)').bind(t - 365 * DAY),
      env.DB.prepare('DELETE FROM subscribers WHERE confirmed_at IS NULL AND asked_at <= ?').bind(t - 7 * DAY),
      env.DB.prepare('DELETE FROM stats WHERE day < ?').bind(day(t - 730 * DAY)),
      ...queueReminders(env, t),
    ]);
    await sendSubscriptionEmails(env); // Emails about a plan come before the list.
    await sendNewsChecks(env).catch((e) => console.error('news: ' + e.message));
  },
};
