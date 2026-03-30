const crypto = require('crypto');

function getIssuerKeyId() {
  return process.env.ISSUER_KEY_ID || 'v1';
}

function loadIssuerPrivateKeyPem() {
  const pem = process.env.ISSUER_RSA_PRIVATE_KEY_PEM;
  if (pem) return pem;

  // Demo-only escape hatch: allow examples to run without key provisioning.
  // Production deployments SHOULD provide a stable key via ISSUER_RSA_PRIVATE_KEY_PEM.
  if (process.env.PAAPV2_DEMO_EPHEMERAL_RSA === '1') {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });
    return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  }

  throw new Error('ISSUER_RSA_PRIVATE_KEY_PEM is required for PAAP v2 issuance');
}

let cached = null;

function getIssuerKeyMaterial() {
  if (cached) return cached;

  const keyId = getIssuerKeyId();
  const privateKeyPem = loadIssuerPrivateKeyPem();

  const privateKeyObj = crypto.createPrivateKey(privateKeyPem);
  const publicKeyObj = crypto.createPublicKey(privateKeyObj);

  const privateJwk = privateKeyObj.export({ format: 'jwk' });
  const publicJwk = publicKeyObj.export({ format: 'jwk' });

  cached = { keyId, privateKeyPem, privateJwk, publicJwk };
  return cached;
}

module.exports = {
  getIssuerKeyMaterial
};
