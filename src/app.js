const express = require('express'), session = require('express-session'), helmet = require('helmet');
const PgStore = require('connect-pg-simple')(session);
const rateLimit = require('express-rate-limit'), multer = require('multer'), bcrypt = require('bcryptjs');
const crypto = require('crypto'), path = require('path');
const { pool, tx } = require('./db');
const { audit, verifyChain } = require('./audit');
const { authorize, HttpError, UUID } = require('./authz');

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;

function createApp() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"] } } }));
  app.use(express.json({ limit: '10kb' }));
  app.use(session({
    store: new PgStore({ pool, createTableIfMissing: true }),
    secret: process.env.SESSION_SECRET || 'dev-only-secret', name: 'tv.sid', resave: false, saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 3600e3 },
  }));
  // CSRF: every state-changing request (except login/signup) needs the per-session token.
  app.use((req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || ['/api/login', '/api/signup'].includes(req.path)) return next();
    const t = req.get('x-csrf-token');
    if (!req.session.csrf || !t || t.length !== req.session.csrf.length ||
        !crypto.timingSafeEqual(Buffer.from(t), Buffer.from(req.session.csrf))) return res.status(403).json({ error: 'Bad CSRF token' });
    next();
  });
  // Session -> user is re-read from DB each request (role changes / deletions apply immediately).
  app.use(wrap(async (req, res, next) => {
    if (req.session.uid) {
      const { rows: [u] } = await pool.query('SELECT id,email,role FROM users WHERE id=$1', [req.session.uid]);
      req.user = u || null;
    }
    next();
  }));
  const need = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'Login required' });
  const authLimiter = rateLimit({ windowMs: 15 * 60e3, limit: process.env.NODE_ENV === 'test' ? 1000 : 20, standardHeaders: true, legacyHeaders: false });

  const startSession = (req, user) => new Promise((ok, no) => req.session.regenerate(e => {
    if (e) return no(e);
    req.session.uid = user.id; req.session.csrf = crypto.randomBytes(24).toString('hex'); ok(req.session.csrf);
  }));

  app.post('/api/signup', authLimiter, wrap(async (req, res) => {
    const { email, password } = req.body || {};
    if (typeof email !== 'string' || !EMAIL.test(email) || typeof password !== 'string' || password.length < 10 || password.length > 128)
      return res.status(400).json({ error: 'Valid email and a password of 10-128 chars required' });
    const e = email.trim().toLowerCase();
    const role = process.env.ADMIN_EMAIL && e === process.env.ADMIN_EMAIL.toLowerCase() ? 'admin' : 'user';
    const hash = await bcrypt.hash(password, 12);
    try {
      const user = await tx(async c => {
        const { rows: [u] } = await c.query('INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3) RETURNING id,email,role', [e, hash, role]);
        await audit(c, u, 'signup'); return u;
      });
      res.json({ user, csrf: await startSession(req, user) });
    } catch (err) { if (err.code === '23505') return res.status(409).json({ error: 'Email already registered' }); throw err; }
  }));

  const DUMMY = bcrypt.hashSync('dummy-password', 12);
  app.post('/api/login', authLimiter, wrap(async (req, res) => {
    const { email, password } = req.body || {};
    if (typeof email !== 'string' || typeof password !== 'string') return res.status(400).json({ error: 'Invalid credentials' });
    const { rows: [u] } = await pool.query('SELECT * FROM users WHERE email=$1', [email.trim().toLowerCase()]);
    const ok = await bcrypt.compare(password, u ? u.password_hash : DUMMY);
    if (!u || !ok) return res.status(401).json({ error: 'Invalid credentials' });
    await tx(c => audit(c, u, 'login'));
    res.json({ user: { id: u.id, email: u.email, role: u.role }, csrf: await startSession(req, u) });
  }));
  app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
  app.get('/api/me', need, (req, res) => res.json({ user: req.user, csrf: req.session.csrf }));

  // My documents: owned + shared with me
  app.get('/api/documents', need, wrap(async (req, res) => {
    const cols = 'd.id,d.filename,d.mime,d.size,d.created_at';
    const owned = await pool.query(`SELECT ${cols} FROM documents d WHERE d.owner_id=$1 ORDER BY d.created_at DESC`, [req.user.id]);
    const shared = await pool.query(
      `SELECT ${cols}, s.level, u.email AS owner_email FROM shares s JOIN documents d ON d.id=s.doc_id
       JOIN users u ON u.id=d.owner_id WHERE s.user_id=$1 ORDER BY d.created_at DESC`, [req.user.id]);
    res.json({ owned: owned.rows, shared: shared.rows });
  }));

  app.post('/api/documents', need, upload.single('file'), wrap(async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'file required' });
    const name = path.basename(req.file.originalname).replace(/[^\w.\- ]/g, '_').slice(0, 200) || 'file';
    const doc = await tx(async c => {
      const { rows: [d] } = await c.query(
        'INSERT INTO documents(owner_id,filename,mime,size,content) VALUES($1,$2,$3,$4,$5) RETURNING id,filename,mime,size,created_at',
        [req.user.id, name, req.file.mimetype || 'application/octet-stream', req.file.size, req.file.buffer]);
      await audit(c, req.user, 'upload', d.id, name); return d;
    });
    res.status(201).json(doc);
  }));

  app.get('/api/documents/:id', need, wrap(async (req, res) => {
    const { doc, level } = await authorize(pool, req.user, req.params.id, 'view');
    res.json({ ...doc, level });
  }));

  const sendFile = (action, disposition) => wrap(async (req, res) => {
    const file = await tx(async c => {
      const { doc } = await authorize(c, req.user, req.params.id, action);
      const { rows: [f] } = await c.query('SELECT content FROM documents WHERE id=$1', [doc.id]);
      await audit(c, req.user, action, doc.id, doc.filename); return { doc, content: f.content };
    });
    res.set({
      'Content-Type': disposition === 'inline' && /^(application\/pdf|image\/(png|jpeg|gif|webp)|text\/plain)$/.test(file.doc.mime) ? file.doc.mime : 'application/octet-stream',
      'Content-Disposition': `${disposition}; filename*=UTF-8''${encodeURIComponent(file.doc.filename)}`,
      'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, no-store',
      'Content-Security-Policy': "sandbox; default-src 'none'",
    });
    res.send(file.content);
  });
  app.get('/api/documents/:id/view', need, sendFile('view', 'inline'));
  app.get('/api/documents/:id/download', need, sendFile('download', 'attachment'));

  app.post('/api/documents/:id/shares', need, wrap(async (req, res) => {
    const { email, level } = req.body || {};
    if (!['view', 'download'].includes(level) || typeof email !== 'string') return res.status(400).json({ error: 'email and level (view|download) required' });
    await tx(async c => {
      const { doc } = await authorize(c, req.user, req.params.id, 'share');
      const { rows: [t] } = await c.query('SELECT id,email FROM users WHERE email=$1', [email.trim().toLowerCase()]);
      if (!t) throw new HttpError(404, 'User not found');
      if (t.id === doc.owner_id) throw new HttpError(400, 'Owner already has full access');
      await c.query(`INSERT INTO shares(doc_id,user_id,level) VALUES($1,$2,$3)
        ON CONFLICT (doc_id,user_id) DO UPDATE SET level=EXCLUDED.level`, [doc.id, t.id, level]);
      await audit(c, req.user, 'share', doc.id, `${t.email}:${level}`);
    });
    res.json({ ok: true });
  }));

  app.get('/api/documents/:id/shares', need, wrap(async (req, res) => {
    await authorize(pool, req.user, req.params.id, 'share');
    const { rows } = await pool.query('SELECT u.id,u.email,s.level FROM shares s JOIN users u ON u.id=s.user_id WHERE s.doc_id=$1', [req.params.id]);
    res.json(rows);
  }));

  app.delete('/api/documents/:id/shares/:userId', need, wrap(async (req, res) => {
    if (!UUID.test(req.params.userId)) return res.status(404).json({ error: 'Not found' });
    await tx(async c => {
      const { doc } = await authorize(c, req.user, req.params.id, 'revoke');
      const r = await c.query('DELETE FROM shares WHERE doc_id=$1 AND user_id=$2 RETURNING user_id', [doc.id, req.params.userId]);
      if (!r.rowCount) throw new HttpError(404, 'No such share');
      await audit(c, req.user, 'revoke', doc.id, req.params.userId);
    });
    res.json({ ok: true });
  }));

  app.delete('/api/documents/:id', need, wrap(async (req, res) => {
    await tx(async c => {
      const { doc } = await authorize(c, req.user, req.params.id, 'delete');
      await c.query('DELETE FROM documents WHERE id=$1', [doc.id]);
      await audit(c, req.user, 'delete', doc.id, doc.filename);
    });
    res.json({ ok: true });
  }));

  app.get('/api/documents/:id/audit', need, wrap(async (req, res) => {
    await authorize(pool, req.user, req.params.id, 'audit');
    const { rows } = await pool.query('SELECT seq,ts,actor_email,action,doc_id,detail,hash FROM audit_log WHERE doc_id=$1 ORDER BY seq', [req.params.id]);
    res.json(rows);
  }));
  const adminOnly = (req, res, next) => req.user?.role === 'admin' ? next() : res.status(404).json({ error: 'Not found' });
  app.get('/api/audit', need, adminOnly, wrap(async (req, res) => {
    const { rows } = await pool.query('SELECT seq,ts,actor_email,action,doc_id,detail FROM audit_log ORDER BY seq DESC LIMIT 500');
    res.json(rows);
  }));
  app.get('/api/audit/verify', need, adminOnly, wrap(async (req, res) => res.json(await verifyChain(pool))));

  app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
  app.use(express.static(path.join(__dirname, '..', 'public')));
  app.use((err, req, res, next) => {
    if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
    if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'File too large (10 MB max)' });
    console.error(err); res.status(500).json({ error: 'Server error' });
  });
  return app;
}
module.exports = { createApp };
