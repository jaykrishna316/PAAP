const { spawn } = require('child_process');

function runNode(script, env) {
  return spawn(process.execPath, [script], { stdio: 'inherit', env: { ...process.env, ...env } });
}

const issuerEnv = {
  PAAPV2_ISSUER_ID: process.env.PAAPV2_ISSUER_ID || 'demo-company',
  PAAPV2_SUITE: 'PAAPv2-PP-0x0002-RSABSSA-SHA384-PSS-2048',
  PAAPV2_DEMO_EPHEMERAL_RSA: process.env.PAAPV2_DEMO_EPHEMERAL_RSA || '1',
  PAAPV2_ISSUER_PORT: process.env.PAAPV2_ISSUER_PORT || '4041'
};

const serviceEnv = {
  PORT: process.env.PORT || '4040',
  PAAPV2_ISSUER_BASE_URL: process.env.PAAPV2_ISSUER_BASE_URL || `http://127.0.0.1:${issuerEnv.PAAPV2_ISSUER_PORT}`,
  PAAPV2_V2_MODE: '1'
};

const relayEnv = {
  PAAPV2_RELAY_PORT: process.env.PAAPV2_RELAY_PORT || '4042',
  PAAPV2_SERVICE_BASE_URL: process.env.PAAPV2_SERVICE_BASE_URL || 'http://127.0.0.1:4040',
  PAAPV2_RELAY_MIN_DELAY_MS: process.env.PAAPV2_RELAY_MIN_DELAY_MS || '500',
  PAAPV2_RELAY_MAX_DELAY_MS: process.env.PAAPV2_RELAY_MAX_DELAY_MS || '2500'
};

const issuer = runNode(require.resolve('../paapv2-separated-demo/issuer.js'), issuerEnv);
const service = runNode(require.resolve('./service-v2.js'), serviceEnv);
const relay = runNode(require.resolve('./relay.js'), relayEnv);

function shutdown(code = 0) {
  try {
    issuer.kill('SIGTERM');
  } catch {}
  try {
    service.kill('SIGTERM');
  } catch {}
  try {
    relay.kill('SIGTERM');
  } catch {}
  process.exit(code);
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));

issuer.on('exit', (code) => shutdown(code || 0));
service.on('exit', (code) => shutdown(code || 0));
relay.on('exit', (code) => shutdown(code || 0));

