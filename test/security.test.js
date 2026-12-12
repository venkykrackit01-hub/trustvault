
// Needs a throwaway Postgres: TEST_DATABASE_URL=postgres://... npm test
process.env.NODE_ENV = 'test';
process.env.DATABASE_URL =
  process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');

const { pool, migrate } = require('../src/db');
const { createApp } = require('../src/app');
const { verifyChain } = require('../src/audit');

const app = createApp();
const run = Date.now();

async function user(name) {
  const a = request.agent(app);
  const email = `${name}${run}@t.io`;

  const r = await a
    .post('/api/signup')
    .send({ email, password: 'correct-horse-battery' });

  assert.equal(r.status, 200);

  a.csrf = r.body.csrf;
  a.id = r.body.user.id;
  a.email = email;

  const wrap = m => (u, ...x) =>
    a[m](u).set('X-CSRF-Token', a.csrf);

  a.P = wrap('post');
  a.D = wrap('delete');

  return a;
}

let A, B, C, doc;

before(async () => {
  await migrate();

  A = await user('alice');
  B = await user('bob');
  C = await user('carol');

  const up = await A.P('/api/documents')
    .attach('file', Buffer.from('secret'), 'plan.txt');

  assert.equal(up.status, 201);
  doc = up.body.id;
});

after(() => pool.end());

test('G1: private by default; strangers get 404 on every path, incl. bad ids', async () => {
  for (const p of ['', '/view', '/download', '/shares', '/audit']) {
    assert.equal(
      (await B.get(`/api/documents/${doc}${p}`)).status,
      404,
      p
    );
  }

  assert.equal((await B.get('/api/documents/1')).status, 404);

  assert.equal(
    (await B.get(`/api/documents/${doc}' OR '1'='1`)).status,
    404
  );

  assert.equal(
    (await request(app).get(`/api/documents/${doc}/download`)).status,
    401
  );

  assert.equal((await B.get('/api/documents')).body.shared.length, 0);
});

test('G3: view-only cannot download; download level can', async () => {
  assert.equal(
    (await A.P(`/api/documents/${doc}/shares`)
      .send({ email: B.email, level: 'view' })).status,
    200
  );

  assert.equal(
    (await B.get(`/api/documents/${doc}/view`)).status,
    200
  );

  assert.equal(
    (await B.get(`/api/documents/${doc}/download`)).status,
    403
  );

  await A.P(`/api/documents/${doc}/shares`)
    .send({ email: B.email, level: 'download' });

  assert.equal(
    (await B.get(`/api/documents/${doc}/download`)).status,
    200
  );
});

test('G4: non-owners (even with download) cannot share, revoke, delete, read audit', async () => {
  assert.equal(
    (await B.P(`/api/documents/${doc}/shares`)
      .send({ email: C.email, level: 'view' })).status,
    404
  );

  assert.equal(
    (await B.D(`/api/documents/${doc}/shares/${A.id}`)).status,
    404
  );

  assert.equal(
    (await B.D(`/api/documents/${doc}`)).status,
    404
  );

  assert.equal(
    (await B.get(`/api/documents/${doc}/audit`)).status,
    404
  );

  assert.equal(
    (await C.get(`/api/documents/${doc}`)).status,
    404
  );
});

test('CSRF: state change without token refused', async () => {
  assert.equal(
    (await A.post(`/api/documents/${doc}/shares`)
      .send({ email: C.email, level: 'view' })).status,
    403
  );
});

test('G2: revoke is immediate on the very next request', async () => {
  assert.equal(
    (await B.get(`/api/documents/${doc}/download`)).status,
    200
  );

  assert.equal(
    (await A.D(`/api/documents/${doc}/shares/${B.id}`)).status,
    200
  );

  for (const p of ['', '/view', '/download']) {
    assert.equal(
      (await B.get(`/api/documents/${doc}${p}`)).status,
      404,
      p
    );
  }
});

test('G5: exactly one entry per action; DB refuses UPDATE/DELETE/TRUNCATE; chain verifies; tamper detected', async () => {
  const { rows } = await pool.query(
    'SELECT action,count(*)::int n FROM audit_log WHERE doc_id=$1 GROUP BY action',
    [doc]
  );

  const n = Object.fromEntries(rows.map(r => [r.action, r.n]));

  assert.deepEqual(n, {
    upload: 1,
    share: 2,
    view: 1,
    download: 2,
    revoke: 1
  });

  await assert.rejects(
    pool.query('UPDATE audit_log SET action=$1', ['x']),
    /append-only/
  );

  await assert.rejects(
    pool.query('DELETE FROM audit_log'),
    /append-only/
  );

  await assert.rejects(
    pool.query('TRUNCATE audit_log'),
    /append-only/
  );

  assert.equal((await verifyChain(pool)).ok, true);

  // simulate a DB superuser bypassing the trigger: chain must expose it
  const { rows: [first] } = await pool.query(
    'SELECT seq, detail FROM audit_log ORDER BY seq LIMIT 1'
  );

  await pool.query(
    'ALTER TABLE audit_log DISABLE TRIGGER audit_no_update'
  );

  try {
    await pool.query(
      "UPDATE audit_log SET detail='forged' WHERE seq=$1",
      [first.seq]
    );

    assert.equal((await verifyChain(pool)).ok, false);
  } finally {
    await pool.query(
      'UPDATE audit_log SET detail=$1 WHERE seq=$2',
      [first.detail, first.seq]
    );

    await pool.query(
      'ALTER TABLE audit_log ENABLE TRIGGER audit_no_update'
    );
  }

  assert.equal((await verifyChain(pool)).ok, true);
});

test('Owner can read doc audit; non-admin cannot read global audit', async () => {
  assert.equal(
    (await A.get(`/api/documents/${doc}/audit`)).status,
    200
  );

  assert.equal(
    (await A.get('/api/audit')).status,
    404
  );
});

