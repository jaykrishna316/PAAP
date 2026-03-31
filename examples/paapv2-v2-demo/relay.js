const http = require('http');
const crypto = require('crypto');

const PORT = Number(process.env.PAAPV2_RELAY_PORT || 4042);
const SERVICE_BASE_URL = process.env.PAAPV2_SERVICE_BASE_URL || 'http://127.0.0.1:4040';
const MIN_DELAY_MS = Number(process.env.PAAPV2_RELAY_MIN_DELAY_MS || 500);
const MAX_DELAY_MS = Number(process.env.PAAPV2_RELAY_MAX_DELAY_MS || 2500);

const receipts = new Map(); // relayReceiptId -> { status, serviceReceiptId?, acceptedAt, forwardedAt? }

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

function json(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Content-Length': body.length,
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(body);
}

function delayMs() {
  const span = Math.max(0, MAX_DELAY_MS - MIN_DELAY_MS);
  return MIN_DELAY_MS + Math.floor(Math.random() * (span + 1));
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
            resolve({ status: res.statusCode || 0, body: raw ? JSON.parse(raw) : {} });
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

function postJson(url, payload) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? require('https') : require('http');
    const body = Buffer.from(JSON.stringify(payload));
    const req = lib.request(
      {
        method: 'POST',
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        headers: { 'Content-Type': 'application/json', 'Content-Length': body.length }
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          try {
            const raw = Buffer.concat(chunks).toString('utf8');
            resolve({ status: res.statusCode || 0, body: raw ? JSON.parse(raw) : {} });
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

// eslint-disable-next-line no-console
console.log('\nPAAP v2 demo relay running.');
// eslint-disable-next-line no-console
console.log(`Relay:   http://127.0.0.1:${PORT}`);
// eslint-disable-next-line no-console
console.log(`Service: ${SERVICE_BASE_URL}`);

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') return json(res, 204, {});
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/relay-info') {
      return json(res, 200, { serviceBaseUrl: SERVICE_BASE_URL, minDelayMs: MIN_DELAY_MS, maxDelayMs: MAX_DELAY_MS });
    }

    if (req.method === 'POST' && url.pathname === '/redeem_async') {
      const body = await readJson(req);
      const ms = delayMs();
      const relayReceiptId = crypto.randomUUID();
      receipts.set(relayReceiptId, { status: 'queued', acceptedAt: Date.now() });

      setTimeout(async () => {
        try {
          const r = await postJson(`${SERVICE_BASE_URL}/redeem_async`, body);
          if (r.status >= 400) {
            receipts.set(relayReceiptId, { status: 'error', acceptedAt: Date.now(), forwardedAt: Date.now() });
            return;
          }
          receipts.set(relayReceiptId, {
            status: 'forwarded',
            acceptedAt: receipts.get(relayReceiptId)?.acceptedAt || Date.now(),
            forwardedAt: Date.now(),
            serviceReceiptId: r.body.receiptId
          });
        } catch {
          receipts.set(relayReceiptId, { status: 'error', acceptedAt: Date.now(), forwardedAt: Date.now() });
        }
      }, ms);

      return json(res, 202, { accepted: true, receiptId: relayReceiptId, queuedDelayMs: ms });
    }

    if (req.method === 'GET' && url.pathname === '/redeem_status') {
      const receiptId = url.searchParams.get('receiptId');
      const entry = receiptId ? receipts.get(receiptId) : null;
      if (!entry) return json(res, 404, { error: 'Unknown receiptId' });
      if (entry.status !== 'forwarded') return json(res, 200, { status: entry.status });
      const r = await getJson(`${SERVICE_BASE_URL}/redeem_status?receiptId=${encodeURIComponent(entry.serviceReceiptId)}`);
      return json(res, r.status, r.body);
    }

    if (req.method === 'GET' && url.pathname === '/batch') {
      const batchId = url.searchParams.get('batchId');
      const r = await getJson(`${SERVICE_BASE_URL}/batch?batchId=${encodeURIComponent(batchId || '')}`);
      return json(res, r.status, r.body);
    }

    if (req.method === 'GET' && url.pathname === '/batch_proof') {
      const batchId = url.searchParams.get('batchId');
      const receiptId = url.searchParams.get('receiptId');
      const entry = receiptId ? receipts.get(receiptId) : null;
      if (!entry || entry.status !== 'forwarded') return json(res, 404, { error: 'Unknown receiptId' });
      const r = await getJson(
        `${SERVICE_BASE_URL}/batch_proof?batchId=${encodeURIComponent(batchId || '')}&receiptId=${encodeURIComponent(entry.serviceReceiptId)}`
      );
      return json(res, r.status, r.body);
    }

    return json(res, 404, { error: 'Not found' });
  } catch (e) {
    return json(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, '127.0.0.1');
