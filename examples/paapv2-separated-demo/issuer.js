const http = require('http');
const crypto = require('crypto');

const paap = require('../../packages/paapv2-server/src/index');

const PORT = Number(process.env.PAAPV2_ISSUER_PORT || 4041);

const issuanceCodes = new Map(); // sha256(code) -> { used, expiresAt }
const MAX_BUNDLE = Number(process.env.PAAPV2_MAX_BUNDLE || 20);

function sha256hex(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function json(res, code, obj, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Content-Length': body.length,
    ...extraHeaders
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

function mintIssuanceCodes(count = 5, ttlMs = 7 * 24 * 60 * 60 * 1000) {
  const expiresAt = Date.now() + ttlMs;
  const codes = [];
  for (let i = 0; i < count; i++) {
    const code = crypto.randomUUID();
    issuanceCodes.set(sha256hex(code), { used: false, expiresAt });
    codes.push(code);
  }
  return { codes, expiresAt: new Date(expiresAt).toISOString() };
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  };
}

const pre = mintIssuanceCodes(5);
// eslint-disable-next-line no-console
console.log('\nPAAP v2 separated demo: Issuer running.');
// eslint-disable-next-line no-console
console.log(`Issuer: http://127.0.0.1:${PORT}`);
// eslint-disable-next-line no-console
console.log('Demo issuance codes (one-time):');
pre.codes.forEach((c) => console.log('  -', c));

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') return json(res, 204, {}, corsHeaders());

    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/issuer') {
      return json(res, 200, paap.getIssuerInfo(), corsHeaders());
    }

    if (req.method === 'POST' && url.pathname === '/issue') {
      const body = await readJson(req);
      const { issuanceCode } = body;
      const blinded = body.blinded || body.blindedCommitment || body.blindedElement;
      if (!issuanceCode || !blinded) {
        return json(res, 400, { error: 'issuanceCode and blinded are required' }, corsHeaders());
      }

      const k = sha256hex(issuanceCode);
      const entry = issuanceCodes.get(k);
      if (!entry || entry.used || entry.expiresAt <= Date.now()) {
        return json(res, 401, { error: 'Invalid or already-used issuance code' }, corsHeaders());
      }
      entry.used = true;
      issuanceCodes.set(k, entry);

      const { suiteId } = paap.getIssuerInfo();
      if (suiteId === paap.SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
        const { keyId, blindSignatureHex } = paap.rsabssaBlindSign({ blindedMessageHex: blinded });
        return json(res, 201, { suiteId, keyId, evaluated: blindSignatureHex }, corsHeaders());
      }
      if (suiteId === paap.SUITES.DEMO_RAW_RSA_2048_SHA256) {
        const { keyId, blindSignatureHex } = paap.signBlinded(blinded);
        return json(res, 201, { suiteId, keyId, evaluated: blindSignatureHex }, corsHeaders());
      }

      return json(res, 500, { error: 'Unsupported suite for separated demo' }, corsHeaders());
    }

    // POST /issue_bundle { issuanceCode, blindedList: [hex] }
    if (req.method === 'POST' && url.pathname === '/issue_bundle') {
      const body = await readJson(req);
      const { issuanceCode } = body;
      const blindedList = body.blindedList || body.blinded || [];
      if (!issuanceCode || !Array.isArray(blindedList) || blindedList.length === 0) {
        return json(res, 400, { error: 'issuanceCode and blindedList are required' }, corsHeaders());
      }
      if (blindedList.length > MAX_BUNDLE) {
        return json(res, 400, { error: `blindedList exceeds max bundle size (${MAX_BUNDLE})` }, corsHeaders());
      }

      const k = sha256hex(issuanceCode);
      const entry = issuanceCodes.get(k);
      if (!entry || entry.used || entry.expiresAt <= Date.now()) {
        return json(res, 401, { error: 'Invalid or already-used issuance code' }, corsHeaders());
      }
      entry.used = true;
      issuanceCodes.set(k, entry);

      const { suiteId } = paap.getIssuerInfo();
      if (suiteId === paap.SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
        const evaluatedList = blindedList.map((blinded) => paap.rsabssaBlindSign({ blindedMessageHex: blinded }).blindSignatureHex);
        return json(res, 201, { suiteId, keyId: paap.getIssuerInfo().keyId, evaluatedList }, corsHeaders());
      }
      if (suiteId === paap.SUITES.DEMO_RAW_RSA_2048_SHA256) {
        const evaluatedList = blindedList.map((blinded) => paap.signBlinded(blinded).blindSignatureHex);
        return json(res, 201, { suiteId, keyId: paap.getIssuerInfo().keyId, evaluatedList }, corsHeaders());
      }
      return json(res, 500, { error: 'Unsupported suite for separated demo' }, corsHeaders());
    }

    return json(res, 404, { error: 'Not found' }, corsHeaders());
  } catch (e) {
    return json(res, 500, { error: 'Internal server error' }, corsHeaders());
  }
});

server.listen(PORT, '127.0.0.1');
