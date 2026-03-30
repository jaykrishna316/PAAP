const { spawn } = require('child_process');

function runNode(script, env) {
  const child = spawn(process.execPath, [script], {
    stdio: 'inherit',
    env: { ...process.env, ...env }
  });
  return child;
}

const issuerEnv = {
  PAAPV2_ISSUER_ID: process.env.PAAPV2_ISSUER_ID || 'demo-company',
  PAAPV2_SUITE: 'PAAPv2-PP-0x0002-RSABSSA-SHA384-PSS-2048',
  PAAPV2_DEMO_EPHEMERAL_RSA: process.env.PAAPV2_DEMO_EPHEMERAL_RSA || '1',
  PAAPV2_ISSUER_PORT: process.env.PAAPV2_ISSUER_PORT || '4041'
};

const serviceEnv = {
  PORT: process.env.PORT || '4040',
  PAAPV2_ISSUER_BASE_URL:
    process.env.PAAPV2_ISSUER_BASE_URL || `http://127.0.0.1:${issuerEnv.PAAPV2_ISSUER_PORT}`
};

const issuer = runNode(require.resolve('./issuer.js'), issuerEnv);
const service = runNode(require.resolve('./service.js'), serviceEnv);

function shutdown(code = 0) {
  try {
    issuer.kill('SIGTERM');
  } catch {}
  try {
    service.kill('SIGTERM');
  } catch {}
  process.exit(code);
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));

issuer.on('exit', (code) => shutdown(code || 0));
service.on('exit', (code) => shutdown(code || 0));
