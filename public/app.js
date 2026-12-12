let csrf = '';
const $ = s => document.querySelector(s), esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
async function api(path, method = 'GET', body, form) {
  const opt = { method, headers: { 'X-CSRF-Token': csrf }, credentials: 'same-origin' };
  if (form) opt.body = form; else if (body) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch('/api' + path, opt), j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.status); return j;
}
const msg = t => { $('#msg').textContent = t || ''; };
async function auth(kind) {
  try { const j = await api('/' + kind, 'POST', { email: $('#email').value, password: $('#pw').value }); csrf = j.csrf; msg(); show(); }
  catch (e) { msg(e.message); }
}
async function show() {
  try { const m = await api('/me'); csrf = m.csrf; $('#who').textContent = m.user.email + ' (' + m.user.role + ')'; $('#auth').hidden = true; $('#main').hidden = false; load(); }
  catch { $('#auth').hidden = false; $('#main').hidden = true; }
}
async function load() {
  const d = await api('/documents');
  $('#owned').innerHTML = d.owned.map(x => `<li><b>${esc(x.filename)}</b> <a href="/api/documents/${x.id}/view" target="_blank">view</a>
    <a href="/api/documents/${x.id}/download">download</a>
    <button data-share="${x.id}">share</button> <button data-shares="${x.id}">manage</button>
    <button data-audit="${x.id}">audit</button> <button data-del="${x.id}">delete</button></li>`).join('') || '<li>None</li>';
  $('#shared').innerHTML = d.shared.map(x => `<li><b>${esc(x.filename)}</b> from ${esc(x.owner_email)} [${x.level}]
    <a href="/api/documents/${x.id}/view" target="_blank">view</a>
    ${x.level === 'download' ? `<a href="/api/documents/${x.id}/download">download</a>` : ''}</li>`).join('') || '<li>None</li>';
}
document.addEventListener('click', async e => {
  const b = e.target.dataset; if (!e.target.matches('button')) return;
  try {
    if (b.share) { const email = prompt('Share with (email):'), level = prompt('Level: view or download', 'view'); if (email) await api(`/documents/${b.share}/shares`, 'POST', { email, level }); msg('Shared'); }
    if (b.shares) { const s = await api(`/documents/${b.shares}/shares`); $('#panel').innerHTML = '<h3>Access</h3>' + (s.map(x => `${esc(x.email)} [${x.level}] <button data-rv="${b.shares}|${x.id}">revoke</button><br>`).join('') || 'No one'); }
    if (b.rv) { const [d, u] = b.rv.split('|'); await api(`/documents/${d}/shares/${u}`, 'DELETE'); msg('Revoked'); $('#panel').innerHTML = ''; }
    if (b.audit) { const a = await api(`/documents/${b.audit}/audit`); $('#panel').innerHTML = '<h3>Audit</h3><pre>' + esc(a.map(x => `${x.ts}  ${x.actor_email}  ${x.action}  ${x.detail}`).join('\n')) + '</pre>'; }
    if (b.del && confirm('Delete?')) { await api(`/documents/${b.del}`, 'DELETE'); load(); }
  } catch (err) { msg(err.message); }
});
$('#login').onclick = () => auth('login'); $('#signup').onclick = () => auth('signup');
$('#logout').onclick = async () => { await api('/logout', 'POST'); show(); };
$('#up').onsubmit = async e => { e.preventDefault(); try { await api('/documents', 'POST', null, new FormData(e.target)); e.target.reset(); load(); } catch (err) { msg(err.message); } };
show();
