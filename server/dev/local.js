/* Test helpers: Node's built-in database stands in for Cloudflare D1, and Stripe's signature is made with a test key. */
import { DatabaseSync } from 'node:sqlite';
import { createHmac } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const root = fileURLToPath(new URL('../..', import.meta.url));

/** The database's tables, from every file in server/migrations, in order. */
export const schema = () => readdirSync(resolve(root, 'server/migrations')).sort().map((f) => readFileSync(resolve(root, 'server/migrations', f), 'utf8')).join('\n');
/** The parts of the D1 interface the server uses. Every call waits a turn, so parallel requests really interleave. */
export function openDB() {
  const sq = new DatabaseSync(':memory:');
  sq.exec(schema());
  const turn = () => new Promise((r) => setImmediate(r));
  const stmt = (sql, args = []) => ({
    sql, args, bind: (...a) => stmt(sql, a),
    first: async () => { await turn(); return sq.prepare(sql).all(...args)[0] ?? null; },
    all: async () => { await turn(); return { results: sq.prepare(sql).all(...args) }; },
    run: async () => { await turn(); sq.prepare(sql).run(...args); return { success: true }; },
  });
  return { prepare: (sql) => stmt(sql), batch: async (list) => {
    await turn(); sq.exec('BEGIN');
    try { for (const s of list) sq.prepare(s.sql).run(...s.args); sq.exec('COMMIT'); } catch (e) { sq.exec('ROLLBACK'); throw e; }
  } };
}
/** Same split as the live database: each part stays under D1's limit for one statement. */
export function bankParts(rows, max = 80000) {
  const parts = []; let part = [], size = 0;
  for (const r of rows) { const n = Buffer.byteLength(JSON.stringify(r).replaceAll("'", "''")) + 1; if (size + n > max && part.length) { parts.push(part); part = []; size = 0; } part.push(r); size += n; }
  if (part.length) parts.push(part);
  return parts.map((p) => JSON.stringify(p));
}
export const signEvent = (key, raw, at = Math.floor(Date.now() / 1000)) => `t=${at},v1=${createHmac('sha256', key).update(at + '.' + raw).digest('hex')}`;
