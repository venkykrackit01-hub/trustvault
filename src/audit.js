const crypto = require('crypto');
const h = (...p) => crypto.createHash('sha256').update(p.map(x => x ?? '').join('|')).digest('hex');
const rowHash = (prev, r) => h(prev, r.ts, r.actor_id, r.action, r.doc_id, r.detail);
const GENESIS = '0'.repeat(64);
// Must be called with the transaction client so the entry is atomic with the action.
async function audit(c, user, action, docId = null, detail = '') {
  await c.query('SELECT pg_advisory_xact_lock(7001)'); // serialise chain appends
  const { rows } = await c.query('SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1');
  const prev = rows[0]?.hash || GENESIS;
  const r = { ts: new Date().toISOString(), actor_id: user?.id || null, action, doc_id: docId, detail };
  await c.query(
    'INSERT INTO audit_log(ts,actor_id,actor_email,action,doc_id,detail,prev_hash,hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',
    [r.ts, r.actor_id, user?.email || null, action, docId, detail, prev, rowHash(prev, r)]);
}
async function verifyChain(pool) {
  const { rows } = await pool.query('SELECT * FROM audit_log ORDER BY seq');
  let prev = GENESIS;
  for (const r of rows) {
    const x = { ...r, ts: new Date(r.ts).toISOString() };
    if (r.prev_hash !== prev || r.hash !== rowHash(prev, x)) return { ok: false, brokenAtSeq: Number(r.seq) };
    prev = r.hash;
  }
  return { ok: true, entries: rows.length };
}
module.exports = { audit, verifyChain };
