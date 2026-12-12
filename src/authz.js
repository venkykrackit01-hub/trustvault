// THE ONLY place document access is decided. Every route calls this; permissions are
// re-read from the DB on every call (no caching, no tokens carrying rights) => revoke is instant.
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
class HttpError extends Error { constructor(s, m) { super(m); this.status = s; } }
const OWNER_ONLY = new Set(['share', 'revoke', 'delete', 'audit']);
async function authorize(c, user, docId, action) {
  if (!user) throw new HttpError(401, 'Login required');
  if (!UUID.test(String(docId))) throw new HttpError(404, 'Not found');
  const { rows: [d] } = await c.query('SELECT id,owner_id,filename,mime,size,created_at FROM documents WHERE id=$1', [docId]);
  if (!d) throw new HttpError(404, 'Not found');
  if (user.role === 'admin' || d.owner_id === user.id) return { doc: d, level: 'owner' };
  if (OWNER_ONLY.has(action)) throw new HttpError(404, 'Not found'); // hide existence from strangers
  const { rows: [g] } = await c.query('SELECT level FROM shares WHERE doc_id=$1 AND user_id=$2', [docId, user.id]);
  if (!g) throw new HttpError(404, 'Not found'); // same response as "does not exist"
  if (action === 'view' || (action === 'download' && g.level === 'download')) return { doc: d, level: g.level };
  throw new HttpError(403, 'Your permission level does not allow this');
}
module.exports = { authorize, HttpError, UUID };
