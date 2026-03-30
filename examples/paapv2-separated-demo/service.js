const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const paap = require('../../packages/paapv2-server/src/index');

const PORT = Number(process.env.PORT || 4040);
const ISSUER_BASE_URL = process.env.PAAPV2_ISSUER_BASE_URL || 'http://127.0.0.1:4041';

const spentNullifiers = new Set(); // `${keyId}:${contextId}:${nullifier}`

let cachedIssuerInfo = null;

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
      {
        method: 'GET',
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        headers: { Accept: 'application/json' }
      },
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
  return cachedIssuerInfo;
}

(async () => {
  try {
    await refreshIssuerInfo();
    // eslint-disable-next-line no-console
    console.log(`Loaded issuer info from ${ISSUER_BASE_URL}`);
  } catch (e) {
    // eslint-disable-next-line no-console
    console.warn(`Failed to pre-load issuer info from ${ISSUER_BASE_URL}: ${e?.message || e}`);
  }
})();

// eslint-disable-next-line no-console
console.log('\nPAAP v2 separated demo: Service running.');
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
    if (req.method === 'POST' && url.pathname === '/refresh-issuer') {
      cachedIssuerInfo = await refreshIssuerInfo();
      return json(res, 200, { ok: true, issuer: cachedIssuerInfo });
    }

    if (req.method === 'POST' && url.pathname === '/redeem') {
      const body = await readJson(req);
      const contextId = body.contextId || body.surveyId || 'demo-survey';
      const credential = body.credential || {};

      const issuerInfo = cachedIssuerInfo || (await refreshIssuerInfo());
      if (!issuerInfo?.suiteId || !issuerInfo?.publicJwk || !issuerInfo?.keyId || !issuerInfo?.issuerId) {
        return json(res, 500, { error: 'Issuer info unavailable' });
      }

      if (!credential.commitment || !credential.signature) {
        return json(res, 400, { error: 'credential.commitment and credential.signature are required' });
      }
      const expectedKeyId = credential.keyId || issuerInfo.keyId;
      if (expectedKeyId !== issuerInfo.keyId) return json(res, 401, { error: 'Invalid keyId' });

      if (issuerInfo.suiteId === paap.SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
        const message = paap.computeCredentialMessageBytesV1({
          suiteId: issuerInfo.suiteId,
          issuerId: issuerInfo.issuerId,
          keyId: expectedKeyId,
          contextId,
          commitmentHex: credential.commitment
        });
        const ok = paap.rsabssaVerify({ message, signatureHex: credential.signature, publicJwk: issuerInfo.publicJwk });
        if (!ok) return json(res, 401, { error: 'Invalid credential' });
      } else if (issuerInfo.suiteId === paap.SUITES.DEMO_RAW_RSA_2048_SHA256) {
        const ok = paap.verifyCommitmentSignatureWithPublicJwk(credential.commitment, credential.signature, issuerInfo.publicJwk);
        if (!ok) return json(res, 401, { error: 'Invalid credential' });
      } else {
        return json(res, 500, { error: 'Unsupported suite for separated demo' });
      }

      const nullifier = paap.computeNullifierHexScoped({
        commitmentHex: credential.commitment,
        contextId,
        issuerId: issuerInfo.issuerId,
        keyId: expectedKeyId,
        suiteId: issuerInfo.suiteId
      });
      const spentKey = `${expectedKeyId}:${contextId}:${nullifier}`;
      if (spentNullifiers.has(spentKey)) return json(res, 409, { error: 'Credential already redeemed' });
      spentNullifiers.add(spentKey);

      return json(res, 201, {
        submissionToken: crypto.randomUUID(),
        expiresAt: new Date(Date.now() + 3600_000).toISOString()
      });
    }

    return json(res, 404, { error: 'Not found' });
  } catch (e) {
    return json(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, '127.0.0.1');
