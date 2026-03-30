const crypto = require('crypto');
const { getIssuerKeyMaterial } = require('./issuerKeys');
const { base64UrlToBigInt, bigIntToHex, hexToBigInt, modPow } = require('./bigint');
const { getModp14 } = require('./modp14');
const oprf = require('./oprfModp14');
const { getOprfKeyMaterialModp14 } = require('./oprfKeys');
const { modInv } = require('./bigint');

const SUITES = {
  // v1 public protocol baseline: publicly verifiable blind signatures (RSA-PSS after finalize).
  PP_0X0002_RSABSSA_SHA384_PSS_2048: 'PAAPv2-PP-0x0002-RSABSSA-SHA384-PSS-2048',
  // Demo-only suite. See protocol/paapv2/SECURITY.md for the production upgrade path.
  DEMO_RAW_RSA_2048_SHA256: 'PAAPv2-DEMO-RAW-RSA-2048-SHA256',
  // VOPRF-inspired OPRF suite over a standard MODP group.
  OPRF_MODP14_SHA256: 'PAAPv2-OPRF-MODP14-SHA256'
};

function getIssuerId() {
  return process.env.PAAPV2_ISSUER_ID || process.env.ISSUER_ID || 'issuer';
}

function getRsaParams() {
  const { keyId, privateJwk, publicJwk } = getIssuerKeyMaterial();
  const n = base64UrlToBigInt(publicJwk.n);
  const e = base64UrlToBigInt(publicJwk.e);
  const d = base64UrlToBigInt(privateJwk.d);
  return { keyId, n, e, d, publicJwk: { kty: 'RSA', n: publicJwk.n, e: publicJwk.e } };
}

function getRsaPublicParamsFromJwk(publicJwk) {
  if (!publicJwk?.n || !publicJwk?.e) throw new Error('Missing RSA publicJwk n/e');
  const n = base64UrlToBigInt(publicJwk.n);
  const e = base64UrlToBigInt(publicJwk.e);
  return { n, e, publicJwk: { kty: 'RSA', n: publicJwk.n, e: publicJwk.e } };
}

function getSuiteId() {
  return process.env.PAAPV2_SUITE || SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048;
}

function normalizeCommitmentHex(commitmentHex) {
  if (typeof commitmentHex !== 'string') throw new Error('commitment must be hex string');
  const normalized = commitmentHex.startsWith('0x') ? commitmentHex.slice(2) : commitmentHex;
  if (!/^[0-9a-fA-F]+$/.test(normalized)) throw new Error('commitment must be hex');
  if (normalized.length !== 64) throw new Error('commitment must be 32 bytes hex (64 chars)');
  return normalized.toLowerCase();
}

function normalizeSignatureHex(signatureHex) {
  if (typeof signatureHex !== 'string') throw new Error('signature must be hex string');
  const normalized = signatureHex.startsWith('0x') ? signatureHex.slice(2) : signatureHex;
  if (!/^[0-9a-fA-F]+$/.test(normalized)) throw new Error('signature must be hex');
  return normalized.toLowerCase();
}

function signBlinded(blindedHex) {
  const { keyId, n, d } = getRsaParams();
  const blinded = hexToBigInt(blindedHex);
  if (blinded <= 0n || blinded >= n) throw new Error('blinded value out of range');
  const sig = modPow(blinded, d, n);
  return { keyId, blindSignatureHex: bigIntToHex(sig) };
}

function verifyCommitmentSignature(commitmentHex, signatureHex, expectedKeyId) {
  const { keyId, n, e } = getRsaParams();
  if (expectedKeyId && expectedKeyId !== keyId) return false;

  const commitment = hexToBigInt(normalizeCommitmentHex(commitmentHex));
  const sig = hexToBigInt(normalizeSignatureHex(signatureHex));
  if (sig <= 0n || sig >= n) return false;

  const recovered = modPow(sig, e, n);
  return recovered === commitment;
}

function verifyCommitmentSignatureWithPublicJwk(commitmentHex, signatureHex, publicJwk) {
  const { n, e } = getRsaPublicParamsFromJwk(publicJwk);

  const commitment = hexToBigInt(normalizeCommitmentHex(commitmentHex));
  const sig = hexToBigInt(normalizeSignatureHex(signatureHex));
  if (sig <= 0n || sig >= n) return false;

  const recovered = modPow(sig, e, n);
  return recovered === commitment;
}

function computeCredentialMessageBytesV1({ suiteId, issuerId, keyId, contextId, commitmentHex }) {
  if (!suiteId) throw new Error('suiteId is required');
  if (!issuerId) throw new Error('issuerId is required');
  if (!keyId) throw new Error('keyId is required');
  if (!contextId) throw new Error('contextId is required');
  const normalized = normalizeCommitmentHex(commitmentHex);
  const material = `paapv2|cred|${suiteId}|${issuerId}|${keyId}|${contextId}|` + normalized;
  return Buffer.from(material, 'utf8');
}

function i2osp(bi, len) {
  let hex = bi.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const buf = Buffer.from(hex, 'hex');
  if (buf.length > len) throw new Error('i2osp: integer too large');
  if (buf.length === len) return buf;
  const out = Buffer.alloc(len);
  buf.copy(out, len - buf.length);
  return out;
}

function os2ip(buf) {
  return BigInt('0x' + Buffer.from(buf).toString('hex'));
}

function mgf1Sha384(seed, maskLen) {
  const hLen = 48;
  const count = Math.ceil(maskLen / hLen);
  const out = Buffer.alloc(count * hLen);
  for (let i = 0; i < count; i += 1) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(i, 0);
    const digest = crypto.createHash('sha384').update(seed).update(c).digest();
    digest.copy(out, i * hLen);
  }
  return out.subarray(0, maskLen);
}

function emsaPssEncodeSha384(message, emBits, { salt } = {}) {
  const hLen = 48;
  const emLen = Math.ceil(emBits / 8);
  const sLen = salt ? salt.length : hLen;
  if (emLen < hLen + sLen + 2) throw new Error('pss: encoding error');

  const mHash = crypto.createHash('sha384').update(message).digest();
  const saltBytes = salt || crypto.randomBytes(sLen);
  const mPrime = Buffer.concat([Buffer.alloc(8, 0x00), mHash, saltBytes]);
  const H = crypto.createHash('sha384').update(mPrime).digest();

  const psLen = emLen - sLen - hLen - 2;
  const PS = Buffer.alloc(psLen, 0x00);
  const DB = Buffer.concat([PS, Buffer.from([0x01]), saltBytes]);
  const dbMask = mgf1Sha384(H, emLen - hLen - 1);
  const maskedDB = Buffer.alloc(DB.length);
  for (let i = 0; i < DB.length; i += 1) maskedDB[i] = DB[i] ^ dbMask[i];

  const unusedBits = 8 * emLen - emBits;
  maskedDB[0] &= 0xff >> unusedBits;

  const EM = Buffer.concat([maskedDB, H, Buffer.from([0xbc])]);
  return { EM, salt: saltBytes };
}

function rsabssaBlind({ message, publicJwk, salt, blindFactor }) {
  const { n, e } = getRsaPublicParamsFromJwk(publicJwk);
  const emBits = n.toString(2).length - 1; // emBits = modBits - 1
  const k = Math.ceil(n.toString(2).length / 8);
  const { EM, salt: usedSalt } = emsaPssEncodeSha384(message, emBits, { salt });
  if (EM.length !== k) throw new Error('pss: unexpected EM length');
  const m = os2ip(EM);
  if (m <= 0n || m >= n) throw new Error('pss: message representative out of range');

  let r = blindFactor;
  if (!r) {
    while (true) {
      r = BigInt('0x' + crypto.randomBytes(k).toString('hex')) % n;
      if (r <= 1n) continue;
      try {
        modInv(r, n);
        break;
      } catch {
        // retry
      }
    }
  }
  const rInv = modInv(r, n);
  const rPowE = modPow(r, e, n);
  const blinded = (m * rPowE) % n;

  return {
    blindedMessageHex: i2osp(blinded, k).toString('hex'),
    state: {
      blindFactorInvHex: i2osp(rInv, k).toString('hex'),
      saltHex: usedSalt.toString('hex')
    }
  };
}

function rsabssaBlindSign({ blindedMessageHex }) {
  const { keyId, n, d } = getRsaParams();
  const k = Math.ceil(n.toString(2).length / 8);
  const blinded = os2ip(Buffer.from(blindedMessageHex, 'hex'));
  if (blinded <= 0n || blinded >= n) throw new Error('blinded message out of range');
  const sigBlind = modPow(blinded, d, n);
  return { keyId, blindSignatureHex: i2osp(sigBlind, k).toString('hex') };
}

function rsabssaFinalize({ blindSignatureHex, state, publicJwk }) {
  const { n } = getRsaPublicParamsFromJwk(publicJwk);
  const k = Math.ceil(n.toString(2).length / 8);
  const sBlind = os2ip(Buffer.from(blindSignatureHex, 'hex'));
  if (sBlind <= 0n || sBlind >= n) throw new Error('blind signature out of range');
  const rInv = os2ip(Buffer.from(state.blindFactorInvHex, 'hex'));
  const s = (sBlind * rInv) % n;
  return { signatureHex: i2osp(s, k).toString('hex'), saltHex: state.saltHex };
}

function rsabssaVerify({ message, signatureHex, publicJwk, saltLength = 48 }) {
  const key = crypto.createPublicKey({ key: publicJwk, format: 'jwk' });
  const sig = Buffer.from(signatureHex, 'hex');
  return crypto.verify(
    'sha384',
    Buffer.from(message),
    { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength },
    sig
  );
}

function computeNullifierHex(commitmentHex) {
  const normalized = normalizeCommitmentHex(commitmentHex);
  return crypto.createHash('sha256').update(Buffer.from(normalized, 'hex')).digest('hex');
}

function computeNullifierHexScoped({ commitmentHex, contextId, issuerId, keyId, suiteId }) {
  if (!contextId) throw new Error('contextId is required');
  if (!issuerId) throw new Error('issuerId is required');
  if (!keyId) throw new Error('keyId is required');
  const normalized = normalizeCommitmentHex(commitmentHex);
  const suite = suiteId || getSuiteId();
  const material = `paapv2|${suite}|${issuerId}|${keyId}|${contextId}|` + normalized;
  return crypto.createHash('sha256').update(material, 'utf8').digest('hex');
}

module.exports = {
  SUITES,
  getIssuerId,
  getRsaParams,
  getRsaPublicParamsFromJwk,
  getSuiteId,
  normalizeCommitmentHex,
  computeCredentialMessageBytesV1,
  signBlinded,
  verifyCommitmentSignature,
  verifyCommitmentSignatureWithPublicJwk,
  rsabssaBlind,
  rsabssaBlindSign,
  rsabssaFinalize,
  rsabssaVerify,
  computeNullifierHex,
  computeNullifierHexScoped,

  // OPRF (MODP14) suite exports
  getModp14,
  getOprfKeyMaterialModp14,
  oprfBlind: oprf.blind,
  oprfEvaluateBlinded: oprf.evaluateBlinded,
  oprfUnblind: oprf.unblind,
  oprfVerifyToken: oprf.verifyToken,
  oprfComputeTokenOutput: oprf.computeTokenOutput,
  oprfDeriveCommitmentHexFromTokenOutput: oprf.deriveCommitmentHexFromTokenOutput,

  /**
   * Suite-aware public issuer info for `/issuer`.
   */
  getIssuerInfo() {
    const issuerId = getIssuerId();
    const suiteId = getSuiteId();
    if (suiteId === SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
      const { keyId, publicJwk } = getRsaParams();
      return { issuerId, suiteId, keyId, publicJwk };
    }
    if (suiteId === SUITES.DEMO_RAW_RSA_2048_SHA256) {
      const { keyId, publicJwk } = getRsaParams();
      return { issuerId, suiteId, keyId, publicJwk };
    }
    if (suiteId === SUITES.OPRF_MODP14_SHA256) {
      const { keyId, publicKeyHex } = getOprfKeyMaterialModp14();
      const group = getModp14();
      return {
        issuerId,
        suiteId,
        keyId,
        group: { id: group.id, primeHex: group.primeHex, generatorHex: group.generatorHex, elementBytes: group.elementBytes },
        publicKeyHex
      };
    }
    throw new Error(`Unsupported suiteId: ${suiteId}`);
  }
};
