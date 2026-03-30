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
const receipts = new Map(); // receiptId -> { status, readyAt, result? }
const challenges = new Map(); // challengeId -> { difficulty, expiresAt, used }
let submissionCount = 0;

const LOG_PATH = path.join(__dirname, 'transparency-log.jsonl');

let cachedIssuerInfo = null;
let issuerRegistry = null;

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
  const span = Math.max(0, maxDelayMs - minDelayMs);
  const delay = minDelayMs + Math.floor(Math.random() * (span + 1));
  receipts.set(receiptId, { status: 'queued', readyAt: Date.now() + delay });
  setTimeout(() => {
    try {
      const result = fn();
      receipts.set(receiptId, { status: 'ready', result });
    } catch (e) {
      receipts.set(receiptId, { status: 'error', error: 'Internal error' });
    }
  }, delay);
  return delay;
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

      const issuerInfo = await resolveIssuerInfo({ issuerId, issuerBaseUrl });
      if (!issuerInfo?.suiteId || !issuerInfo?.publicJwk || !issuerInfo?.keyId || !issuerInfo?.issuerId) {
        return json(res, 500, { error: 'Issuer info unavailable' });
      }

      const powOk = verifyPow({ challengeId: pow.challengeId, nonce: pow.nonce });
      if (!powOk.ok) return json(res, 429, { error: 'PoW required', reason: powOk.reason });

      const receiptId = crypto.randomUUID();
      const delay = scheduleReceipt(receiptId, () => {
        const result = processRedeemNow({ issuerInfo, contextId, credential });
        if (!result.ok) return result;
        submissionCount += 1;
        return { ok: true, ...result };
      });

      return json(res, 202, { receiptId, queuedDelayMs: delay });
    }

    if (req.method === 'GET' && url.pathname === '/redeem_status') {
      const receiptId = url.searchParams.get('receiptId');
      const entry = receiptId ? receipts.get(receiptId) : null;
      if (!entry) return json(res, 404, { error: 'Unknown receiptId' });
      if (entry.status === 'ready') return json(res, 200, entry.result);
      if (entry.status === 'error') return json(res, 500, { error: entry.error });
      return json(res, 200, { status: entry.status, readyAt: entry.readyAt });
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

    return json(res, 404, { error: 'Not found' });
  } catch (e) {
    return json(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, '127.0.0.1');
