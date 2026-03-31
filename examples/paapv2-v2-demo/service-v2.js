const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const paap = require('../../packages/paapv2-server/src/index');
const { releaseCount } = require('../../packages/paapv2-results-privacy/src/index');
const transparency = require('../../packages/paapv2-transparency/src/index');

const PORT = Number(process.env.PORT || 4040);
const ISSUER_BASE_URL = process.env.PAAPV2_ISSUER_BASE_URL || 'http://127.0.0.1:4041';
const ISSUER_REGISTRY_PATH = path.join(__dirname, 'issuers.json');

const spentNullifiers = new Set(); // `${issuerId}:${keyId}:${contextId}:${nullifier}`
const receipts = new Map(); // receiptId -> { status, batchId?, result? }
const challenges = new Map(); // challengeId -> { difficulty, expiresAt, used }
let submissionCount = 0;

const LOG_PATH = path.join(__dirname, 'transparency-log.jsonl');

let cachedIssuerInfo = null;
let issuerRegistry = null;

// -----------------------------
// v2 batching (Path A)
// -----------------------------

const BATCH_WINDOW_MS = Number(process.env.PAAPV2_BATCH_WINDOW_MS || 5000);
const BATCH_MIN_SIZE = Number(process.env.PAAPV2_BATCH_MIN_SIZE || 5);
const BATCH_MAX_WAIT_MS = Number(process.env.PAAPV2_BATCH_MAX_WAIT_MS || 20000);

let currentBatch = null; // { batchId, startAt, deadlineAt, items: [{ receiptId, requestHashHex, run() }], timer }
const batches = new Map(); // batchId -> { startAt, endAt, size, rootHex, receiptIndex: Map, leafHashes }

function sha256hexBytes(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function batchLeafHashHex({ receiptId, requestHashHex }) {
  return sha256hexBytes(Buffer.from(`paapv2|batchleaf|${receiptId}|${requestHashHex}`, 'utf8'));
}

function ensureBatch() {
  if (currentBatch) return currentBatch;
  const now = Date.now();
  const batchId = crypto.randomUUID();
  currentBatch = {
    batchId,
    startAt: now,
    deadlineAt: now + Math.max(BATCH_WINDOW_MS, 250),
    hardDeadlineAt: now + Math.max(BATCH_MAX_WAIT_MS, BATCH_WINDOW_MS),
    items: [],
    timer: null
  };
  currentBatch.timer = setTimeout(() => closeBatch(batchId), BATCH_WINDOW_MS);
  return currentBatch;
}

function scheduleCloseSoon() {
  if (!currentBatch) return;
  if (currentBatch.timer) clearTimeout(currentBatch.timer);
  currentBatch.timer = setTimeout(() => closeBatch(currentBatch.batchId), 50);
}

function closeBatch(batchId) {
  if (!currentBatch || currentBatch.batchId !== batchId) return;
  const batch = currentBatch;
  currentBatch = null;

  const endAt = Date.now();
  const items = batch.items.slice();
  if (batch.timer) clearTimeout(batch.timer);

  // Shuffle deterministically based on a seed we publish (demo-grade).
  const seedHex = sha256hexBytes(Buffer.from(`paapv2|batchseed|${batch.batchId}|${batch.startAt}|${endAt}|${items.length}`, 'utf8'));
  const seed = Buffer.from(seedHex, 'hex');
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = seed[i % seed.length] % (i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }

  // Build a Merkle-style commitment using the transparency helper.
  const leafHashes = items.map((it) => Buffer.from(batchLeafHashHex(it), 'hex'));
  const rootHex = transparency.merkleRoot(leafHashes).toString('hex');

  const receiptIndex = new Map();
  items.forEach((it, idx) => receiptIndex.set(it.receiptId, idx));

  batches.set(batch.batchId, {
    startAt: batch.startAt,
    endAt,
    size: items.length,
    seedHex,
    rootHex,
    receiptIndex,
    leafHashes
  });

  transparency.appendJsonl(LOG_PATH, {
    type: 'redeem_batch',
    at: new Date(endAt).toISOString(),
    batchId: batch.batchId,
    windowMs: BATCH_WINDOW_MS,
    minSize: BATCH_MIN_SIZE,
    startAt: new Date(batch.startAt).toISOString(),
    endAt: new Date(endAt).toISOString(),
    size: items.length,
    seedHex,
    rootHex
  });

  // Process all items after commitment is recorded.
  items.forEach((it) => {
    try {
      const result = it.run();
      receipts.set(it.receiptId, { status: 'ready', batchId: batch.batchId, result });
    } catch {
      receipts.set(it.receiptId, { status: 'error', batchId: batch.batchId, error: 'Internal error' });
    }
  });
}

function json(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Content-Length': body.length
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (e) {
        reject(e);
      }
    });
  });
}

function serveFile(res, filePath, contentType) {
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, { 'Content-Type': contentType, 'Content-Length': buf.length });
  res.end(buf);
}

function getJson(url) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? require('https') : require('http');
    const req = lib.request(
      { method: 'GET', hostname: u.hostname, port: u.port, path: u.pathname + u.search, headers: { Accept: 'application/json' } },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          try {
            const raw = Buffer.concat(chunks).toString('utf8');
            const body = raw ? JSON.parse(raw) : {};
            resolve({ status: res.statusCode || 0, body });
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function refreshIssuerInfo() {
  const r = await getJson(`${ISSUER_BASE_URL}/issuer`);
  if (r.status >= 400) throw new Error(r.body?.error || 'issuer error');
  cachedIssuerInfo = r.body;
  transparency.appendJsonl(LOG_PATH, {
    type: 'issuer_info_seen',
    at: new Date().toISOString(),
    issuerId: cachedIssuerInfo.issuerId,
    suiteId: cachedIssuerInfo.suiteId,
    keyId: cachedIssuerInfo.keyId
  });
  return cachedIssuerInfo;
}

function loadIssuerRegistry() {
  try {
    issuerRegistry = JSON.parse(fs.readFileSync(ISSUER_REGISTRY_PATH, 'utf8'));
  } catch {
    issuerRegistry = {};
  }
}

async function resolveIssuerInfo({ issuerId, issuerBaseUrl } = {}) {
  if (issuerBaseUrl) {
    const r = await getJson(`${issuerBaseUrl.replace(/\/+$/, '')}/issuer`);
    if (r.status >= 400) throw new Error(r.body?.error || 'issuer error');
    return r.body;
  }

  if (issuerId && issuerRegistry && issuerRegistry[issuerId]) {
    const base = String(issuerRegistry[issuerId]).replace(/\/+$/, '');
    const r = await getJson(`${base}/issuer`);
    if (r.status >= 400) throw new Error(r.body?.error || 'issuer error');
    return r.body;
  }

  return cachedIssuerInfo || (await refreshIssuerInfo());
}

function sha256hexUtf8(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function countLeadingZeroBits(hex) {
  const buf = Buffer.from(hex, 'hex');
  let bits = 0;
  for (const b of buf) {
    if (b === 0) {
      bits += 8;
      continue;
    }
    for (let i = 7; i >= 0; i -= 1) {
      if ((b >> i) & 1) return bits;
      bits += 1;
    }
  }
  return bits;
}

function verifyPow({ challengeId, nonce }) {
  const entry = challenges.get(challengeId);
  if (!entry) return { ok: false, reason: 'not_found' };
  if (entry.used) return { ok: false, reason: 'used' };
  if (entry.expiresAt <= Date.now()) return { ok: false, reason: 'expired' };
  const h = sha256hexUtf8(`paapv2|pow|${challengeId}|` + String(nonce || ''));
  const z = countLeadingZeroBits(h);
  if (z < entry.difficulty) return { ok: false, reason: 'insufficient' };
  entry.used = true;
  challenges.set(challengeId, entry);
  return { ok: true };
}

function issueChallenge({ difficulty = 18, ttlMs = 2 * 60 * 1000 } = {}) {
  const challengeId = crypto.randomUUID();
  challenges.set(challengeId, { difficulty, expiresAt: Date.now() + ttlMs, used: false });
  return { challengeId, difficulty, expiresAt: new Date(Date.now() + ttlMs).toISOString() };
}

function computeNullifierKey({ issuerId, keyId, contextId, nullifier }) {
  return `${issuerId}:${keyId}:${contextId}:${nullifier}`;
}

function processRedeemNow({ issuerInfo, contextId, credential }) {
  const suiteId = issuerInfo.suiteId;
  const expectedKeyId = credential.keyId || issuerInfo.keyId;
  if (expectedKeyId !== issuerInfo.keyId) return { ok: false, status: 401, error: 'Invalid keyId' };

  if (!credential.commitment || !credential.signature) return { ok: false, status: 400, error: 'Missing credential fields' };

  const message = paap.computeCredentialMessageBytesV1({
    suiteId,
    issuerId: issuerInfo.issuerId,
    keyId: expectedKeyId,
    contextId,
    commitmentHex: credential.commitment
  });
  const ok = paap.rsabssaVerify({ message, signatureHex: credential.signature, publicJwk: issuerInfo.publicJwk });
  if (!ok) return { ok: false, status: 401, error: 'Invalid credential' };

  const nullifier = paap.computeNullifierHexScoped({
    commitmentHex: credential.commitment,
    contextId,
    issuerId: issuerInfo.issuerId,
    keyId: expectedKeyId,
    suiteId
  });
  const spentKey = computeNullifierKey({ issuerId: issuerInfo.issuerId, keyId: expectedKeyId, contextId, nullifier });
  if (spentNullifiers.has(spentKey)) return { ok: false, status: 409, error: 'Credential already redeemed' };
  spentNullifiers.add(spentKey);

  const submissionToken = crypto.randomUUID();
  return { ok: true, submissionToken, expiresAt: new Date(Date.now() + 3600_000).toISOString() };
}

function scheduleReceipt(receiptId, fn, { minDelayMs = 750, maxDelayMs = 3500 } = {}) {
  // v2 batches replace per-receipt delay. Keep this helper unused for now.
  const span = Math.max(0, maxDelayMs - minDelayMs);
  return minDelayMs + Math.floor(Math.random() * (span + 1));
}

(async () => {
  try {
    loadIssuerRegistry();
    await refreshIssuerInfo();
    // eslint-disable-next-line no-console
    console.log(`Loaded issuer info from ${ISSUER_BASE_URL}`);
  } catch (e) {
    // eslint-disable-next-line no-console
    console.warn(`Failed to pre-load issuer info from ${ISSUER_BASE_URL}: ${e?.message || e}`);
  }
})();

// eslint-disable-next-line no-console
console.log('\nPAAP v2 demo service (v2 mode) running.');
// eslint-disable-next-line no-console
console.log(`Service: http://127.0.0.1:${PORT}`);
// eslint-disable-next-line no-console
console.log(`Issuer:  ${ISSUER_BASE_URL}`);

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/') {
      return serveFile(res, path.join(__dirname, 'static', 'index.html'), 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && url.pathname === '/sdk/paapv2-browser.js') {
      return serveFile(res, path.join(__dirname, '..', '..', 'packages', 'paapv2-browser', 'src', 'index.js'), 'text/javascript; charset=utf-8');
    }
    if (req.method === 'GET' && url.pathname === '/config') {
      return json(res, 200, { issuerBaseUrl: ISSUER_BASE_URL, issuer: cachedIssuerInfo });
    }
    if (req.method === 'GET' && url.pathname === '/issuers') {
      return json(res, 200, { issuers: issuerRegistry || {} });
    }
    if (req.method === 'POST' && url.pathname === '/refresh-issuer') {
      cachedIssuerInfo = await refreshIssuerInfo();
      return json(res, 200, { ok: true, issuer: cachedIssuerInfo });
    }

    // Anti-abuse challenge (PoW)
    if (req.method === 'GET' && url.pathname === '/challenge') {
      return json(res, 200, issueChallenge());
    }

    // Async redeem entrypoint
    if (req.method === 'POST' && url.pathname === '/redeem_async') {
      const body = await readJson(req);
      const issuerId = body.issuerId;
      const issuerBaseUrl = body.issuerBaseUrl;
      const contextId = body.contextId || body.surveyId || 'demo-survey';
      const credential = body.credential || {};
      const pow = body.pow || {};
      const requestHashHex = sha256hexBytes(Buffer.from(JSON.stringify({ issuerId, contextId, credential }), 'utf8'));

      const issuerInfo = await resolveIssuerInfo({ issuerId, issuerBaseUrl });
      if (!issuerInfo?.suiteId || !issuerInfo?.publicJwk || !issuerInfo?.keyId || !issuerInfo?.issuerId) {
        return json(res, 500, { error: 'Issuer info unavailable' });
      }

      const powOk = verifyPow({ challengeId: pow.challengeId, nonce: pow.nonce });
      if (!powOk.ok) return json(res, 429, { error: 'PoW required', reason: powOk.reason });

      const receiptId = crypto.randomUUID();
      const batch = ensureBatch();
      receipts.set(receiptId, { status: 'queued', batchId: batch.batchId });

      batch.items.push({
        receiptId,
        requestHashHex,
        run: () => {
          const result = processRedeemNow({ issuerInfo, contextId, credential });
          if (!result.ok) return result;
          submissionCount += 1;
          return { ok: true, ...result, batchId: batch.batchId };
        }
      });

      // Close early if the batch reaches its minimum size, otherwise keep windowing.
      if (batch.items.length >= BATCH_MIN_SIZE) scheduleCloseSoon();

      // Hard deadline guard: if we haven't closed within max wait, close now.
      if (Date.now() >= batch.hardDeadlineAt) scheduleCloseSoon();

      return json(res, 202, { receiptId, batchId: batch.batchId, windowMs: BATCH_WINDOW_MS });
    }

    if (req.method === 'GET' && url.pathname === '/redeem_status') {
      const receiptId = url.searchParams.get('receiptId');
      const entry = receiptId ? receipts.get(receiptId) : null;
      if (!entry) return json(res, 404, { error: 'Unknown receiptId' });
      if (entry.status === 'ready') return json(res, 200, entry.result);
      if (entry.status === 'error') return json(res, 500, { error: entry.error });
      return json(res, 200, { status: entry.status, batchId: entry.batchId });
    }

    // Results privacy demo: release only if k met, optionally with noise
    if (req.method === 'GET' && url.pathname === '/results') {
      const k = Number(url.searchParams.get('k') || 10);
      const epsilon = url.searchParams.get('epsilon') ? Number(url.searchParams.get('epsilon')) : null;
      const released = releaseCount({ count: submissionCount, k, epsilon });
      if (released.released) {
        transparency.appendJsonl(LOG_PATH, {
          type: 'results_release',
          at: new Date().toISOString(),
          k,
          epsilon,
          count: released.count,
          noisyCount: released.noisyCount
        });
      }
      return json(res, 200, { submissions: submissionCount, release: released });
    }

    // Transparency log endpoints (demo)
    if (req.method === 'GET' && url.pathname === '/transparency/root') {
      const entries = transparency.readJsonl(LOG_PATH);
      const state = transparency.buildLogState(entries);
      return json(res, 200, { size: entries.length, rootHex: state.rootHex });
    }
    if (req.method === 'GET' && url.pathname === '/transparency/leaf') {
      const idx = Number(url.searchParams.get('index'));
      const entries = transparency.readJsonl(LOG_PATH);
      if (!Number.isInteger(idx) || idx < 0 || idx >= entries.length) return json(res, 400, { error: 'Bad index' });
      const leafHashHex = transparency.hashLeaf(entries[idx]).toString('hex');
      const state = transparency.buildLogState(entries);
      const proof = transparency.inclusionProof(state.leafHashes, idx);
      return json(res, 200, { index: idx, leaf: entries[idx], leafHashHex, rootHex: state.rootHex, proof });
    }

    // Batch commitment endpoints (Path A)
    if (req.method === 'GET' && url.pathname === '/batch') {
      const batchId = url.searchParams.get('batchId');
      const b = batchId ? batches.get(batchId) : null;
      if (!b) return json(res, 404, { error: 'Unknown batchId' });
      return json(res, 200, { batchId, startAt: new Date(b.startAt).toISOString(), endAt: new Date(b.endAt).toISOString(), size: b.size, seedHex: b.seedHex, rootHex: b.rootHex });
    }

    if (req.method === 'GET' && url.pathname === '/batch_proof') {
      const batchId = url.searchParams.get('batchId');
      const receiptId = url.searchParams.get('receiptId');
      const b = batchId ? batches.get(batchId) : null;
      if (!b) return json(res, 404, { error: 'Unknown batchId' });
      const idx = b.receiptIndex.get(receiptId);
      if (idx == null) return json(res, 404, { error: 'Unknown receiptId for batch' });
      const proof = transparency.inclusionProof(b.leafHashes, idx);
      const leafHashHex = b.leafHashes[idx].toString('hex');
      return json(res, 200, { batchId, index: idx, leafHashHex, rootHex: b.rootHex, proof });
    }

    return json(res, 404, { error: 'Not found' });
  } catch (e) {
    return json(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, '127.0.0.1');
