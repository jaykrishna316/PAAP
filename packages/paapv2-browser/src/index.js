const hexToBigInt = (hex) => {
  const normalized = hex.startsWith('0x') ? hex.slice(2) : hex;
  return BigInt('0x' + normalized);
};

const bigIntToHex = (value) => {
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  return hex;
};

const base64UrlToBigInt = (b64url) => {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64url.length + 3) % 4);
  const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  let hex = '';
  bytes.forEach((b) => {
    hex += b.toString(16).padStart(2, '0');
  });
  return BigInt('0x' + hex);
};

const modPow = (base, exponent, modulus) => {
  if (modulus === 0n) throw new Error('modPow: modulus is 0');
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
};

const egcd = (a, b) => {
  let oldR = a;
  let r = b;
  let oldS = 1n;
  let s = 0n;
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return { g: oldR, x: oldS };
};

const modInv = (a, modulus) => {
  const { g, x } = egcd((a % modulus + modulus) % modulus, modulus);
  if (g !== 1n && g !== -1n) throw new Error('modInv: inverse does not exist');
  return (x % modulus + modulus) % modulus;
};

const getRandomBytes = (len) => {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
};

const bytesToHex = (bytes) => Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');

const randomBigIntBelow = (modulus) => {
  const hexLen = modulus.toString(16).length;
  const byteLen = Math.ceil(hexLen / 2);
  const rnd = getRandomBytes(byteLen);
  const r = BigInt('0x' + bytesToHex(rnd));
  return r % modulus;
};

export const generateCommitmentHex = () => bytesToHex(getRandomBytes(32));

export const blindCommitment = async (commitmentHex, publicJwk) => {
  if (!publicJwk?.n || !publicJwk?.e) throw new Error('Missing issuer public key');
  const n = base64UrlToBigInt(publicJwk.n);
  const e = base64UrlToBigInt(publicJwk.e);

  const C = hexToBigInt(commitmentHex);
  if (C <= 0n || C >= n) throw new Error('Commitment out of range');

  let r;
  while (true) {
    r = randomBigIntBelow(n);
    if (r <= 1n) continue;
    try {
      modInv(r, n);
      break;
    } catch {
      // retry
    }
  }

  const rPowE = modPow(r, e, n);
  const blinded = (C * rPowE) % n;

  return {
    blindedCommitmentHex: bigIntToHex(blinded),
    unblindFactorHex: bigIntToHex(r)
  };
};

export const unblindSignature = async (blindSignatureHex, unblindFactorHex, publicJwk) => {
  if (!publicJwk?.n) throw new Error('Missing issuer public key');
  const n = base64UrlToBigInt(publicJwk.n);
  const r = hexToBigInt(unblindFactorHex);
  const rinv = modInv(r, n);
  const Sblind = hexToBigInt(blindSignatureHex);
  const S = (Sblind * rinv) % n;
  return bigIntToHex(S);
};

// -----------------------------------------
// RSABSSA (RSA Blind Signatures + RSA-PSS)
// -----------------------------------------

const normalizeHexString = (hex, { bytes, label }) => {
  if (typeof hex !== 'string') throw new Error(`${label} must be a hex string`);
  const normalized = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]+$/.test(normalized)) throw new Error(`${label} must be hex`);
  if (bytes != null && normalized.length !== bytes * 2) throw new Error(`${label} must be ${bytes} bytes hex`);
  return normalized.toLowerCase();
};

const concatBytes = (...parts) => {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  parts.forEach((p) => {
    out.set(p, off);
    off += p.length;
  });
  return out;
};

const mgf1Sha384 = async (seed, maskLen) => {
  const hLen = 48;
  const count = Math.ceil(maskLen / hLen);
  const out = new Uint8Array(count * hLen);
  for (let i = 0; i < count; i += 1) {
    const c = new Uint8Array(4);
    const view = new DataView(c.buffer);
    view.setUint32(0, i, false);
    const digest = await crypto.subtle.digest('SHA-384', concatBytes(seed, c));
    out.set(new Uint8Array(digest), i * hLen);
  }
  return out.slice(0, maskLen);
};

const emsaPssEncodeSha384 = async (messageBytes, emBits, { saltBytes } = {}) => {
  const hLen = 48;
  const emLen = Math.ceil(emBits / 8);
  const sLen = saltBytes ? saltBytes.length : hLen;
  if (emLen < hLen + sLen + 2) throw new Error('pss: encoding error');

  const mHash = new Uint8Array(await crypto.subtle.digest('SHA-384', messageBytes));
  const salt = saltBytes || getRandomBytes(sLen);
  const mPrime = concatBytes(new Uint8Array(8), mHash, salt);
  const H = new Uint8Array(await crypto.subtle.digest('SHA-384', mPrime));

  const psLen = emLen - sLen - hLen - 2;
  const PS = new Uint8Array(psLen);
  const DB = concatBytes(PS, new Uint8Array([0x01]), salt);
  const dbMask = await mgf1Sha384(H, emLen - hLen - 1);
  const maskedDB = new Uint8Array(DB.length);
  for (let i = 0; i < DB.length; i += 1) maskedDB[i] = DB[i] ^ dbMask[i];

  const unusedBits = 8 * emLen - emBits;
  maskedDB[0] &= 0xff >> unusedBits;

  const EM = concatBytes(maskedDB, H, new Uint8Array([0xbc]));
  return { emBytes: EM, saltBytes: salt };
};

const i2osp = (bi, len) => {
  let hex = bi.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const bytes = Uint8Array.from(hex.match(/.{1,2}/g)?.map((b) => parseInt(b, 16)) || []);
  if (bytes.length > len) throw new Error('i2osp: integer too large');
  const out = new Uint8Array(len);
  out.set(bytes, len - bytes.length);
  return out;
};

const os2ip = (bytes) => {
  let hex = '';
  bytes.forEach((b) => {
    hex += b.toString(16).padStart(2, '0');
  });
  return BigInt('0x' + (hex || '00'));
};

const b64UrlToBytes = (b64url) => {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64url.length + 3) % 4);
  const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  return bytes;
};

const modBitsFromJwk = (publicJwk) => b64UrlToBytes(publicJwk.n).length * 8;

export const computeCredentialMessageBytesV1 = ({ suiteId, issuerId, keyId, contextId, commitmentHex }) => {
  if (!suiteId) throw new Error('suiteId is required');
  if (!issuerId) throw new Error('issuerId is required');
  if (!keyId) throw new Error('keyId is required');
  if (!contextId) throw new Error('contextId is required');
  const normalized = normalizeHexString(commitmentHex, { bytes: 32, label: 'commitment' });
  const material = `paapv2|cred|${suiteId}|${issuerId}|${keyId}|${contextId}|` + normalized;
  return new TextEncoder().encode(material);
};

export const rsabssaBlind = async ({ messageBytes, publicJwk, saltHex, blindFactorHex }) => {
  if (!publicJwk?.n || !publicJwk?.e) throw new Error('Missing issuer RSA public key');
  const n = base64UrlToBigInt(publicJwk.n);
  const e = base64UrlToBigInt(publicJwk.e);
  const k = Math.ceil(modBitsFromJwk(publicJwk) / 8);
  const emBits = modBitsFromJwk(publicJwk) - 1;

  const saltBytes = saltHex
    ? Uint8Array.from(normalizeHexString(saltHex, { bytes: 48, label: 'saltHex' }).match(/.{1,2}/g).map((b) => parseInt(b, 16)))
    : undefined;
  const { emBytes, saltBytes: usedSalt } = await emsaPssEncodeSha384(messageBytes, emBits, { saltBytes });
  if (emBytes.length !== k) throw new Error('pss: unexpected EM length');
  const m = os2ip(emBytes);
  if (m <= 0n || m >= n) throw new Error('pss: message representative out of range');

  let r;
  if (blindFactorHex) {
    r = hexToBigInt(normalizeHexString(blindFactorHex, { bytes: null, label: 'blindFactor' }));
  } else {
    while (true) {
      r = randomBigIntBelow(n);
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
    blindedMessageHex: bytesToHex(i2osp(blinded, k)),
    state: {
      blindFactorInvHex: bytesToHex(i2osp(rInv, k)),
      saltHex: bytesToHex(usedSalt)
    }
  };
};

export const rsabssaFinalize = async ({ blindSignatureHex, state, publicJwk }) => {
  if (!publicJwk?.n) throw new Error('Missing issuer RSA public key');
  const n = base64UrlToBigInt(publicJwk.n);
  const k = Math.ceil(modBitsFromJwk(publicJwk) / 8);
  const sBlind = hexToBigInt(normalizeHexString(blindSignatureHex, { bytes: null, label: 'blindSignature' }));
  const rInv = hexToBigInt(normalizeHexString(state?.blindFactorInvHex, { bytes: null, label: 'blindFactorInv' }));
  const s = (sBlind * rInv) % n;
  return { signatureHex: bytesToHex(i2osp(s, k)), saltHex: state?.saltHex };
};

// -----------------------------
// OPRF (MODP14) client helpers
// -----------------------------

const normalizeHex = (hex, { bytes, label }) => {
  if (typeof hex !== 'string') throw new Error(`${label} must be a hex string`);
  const normalized = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]+$/.test(normalized)) throw new Error(`${label} must be hex`);
  if (bytes != null && normalized.length !== bytes * 2) throw new Error(`${label} must be ${bytes} bytes hex`);
  return normalized.toLowerCase();
};

const padHexToBytes = (hex, bytes) => {
  const normalized = hex.startsWith('0x') ? hex.slice(2) : hex;
  return normalized.padStart(bytes * 2, '0');
};

const bigIntToFixedHex = (value, bytes) => padHexToBytes(bigIntToHex(value), bytes);

const sha256HexUtf8 = async (s) => {
  const data = new TextEncoder().encode(s);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
};

const sha256HexBytes = async (bytes) => {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
};

export const generateTokenInputHex = () => bytesToHex(getRandomBytes(32));

export const oprfBlindModp14 = async ({ tokenInputHex, contextId, issuer, blindScalarHex }) => {
  const suiteId = issuer?.suiteId;
  const keyId = issuer?.keyId;
  const group = issuer?.group;
  if (!suiteId || !keyId || !group?.primeHex || !group?.generatorHex) throw new Error('Missing issuer OPRF parameters');
  if (!contextId) throw new Error('contextId is required');

  const p = hexToBigInt(normalizeHex(group.primeHex, { bytes: null, label: 'primeHex' }));
  const q = (p - 1n) / 2n;
  const elementBytes = group.elementBytes || Math.ceil(group.primeHex.length / 2);

  const input = normalizeHex(tokenInputHex, { bytes: 32, label: 'tokenInput' });

  let u = null;
  for (let ctr = 0; ctr < 8; ctr += 1) {
    const material = `paapv2|oprf|${suiteId}|${keyId}|${contextId}|${ctr}|` + input;
    const h = hexToBigInt(await sha256HexUtf8(material)) % p;
    const candidate = (h * h) % p;
    if (candidate !== 0n && candidate !== 1n) {
      u = candidate;
      break;
    }
  }
  if (u == null) throw new Error('Failed to hash to group element');

  let b;
  if (blindScalarHex) {
    b = hexToBigInt(normalizeHex(blindScalarHex, { bytes: 32, label: 'blindScalar' })) % q;
    if (b <= 1n) throw new Error('blindScalar must be > 1 mod q');
  } else {
    while (true) {
      b = BigInt('0x' + bytesToHex(getRandomBytes(64))) % q;
      if (b > 1n) break;
    }
  }
  const bInv = modInv(b, q);

  const blinded = modPow(u, b, p);
  return {
    blindedElementHex: bigIntToFixedHex(blinded, elementBytes),
    blindFactorInvHex: bigIntToFixedHex(bInv, elementBytes)
  };
};

export const oprfUnblindModp14 = async ({ evaluatedElementHex, blindFactorInvHex, issuer }) => {
  const group = issuer?.group;
  if (!group?.primeHex) throw new Error('Missing issuer OPRF parameters');
  const p = hexToBigInt(normalizeHex(group.primeHex, { bytes: null, label: 'primeHex' }));
  const q = (p - 1n) / 2n;
  const elementBytes = group.elementBytes || Math.ceil(group.primeHex.length / 2);

  const evaluated = hexToBigInt(normalizeHex(evaluatedElementHex, { bytes: null, label: 'evaluatedElement' }));
  if (evaluated <= 1n || evaluated >= p) throw new Error('evaluatedElement out of range');

  const inv = hexToBigInt(normalizeHex(blindFactorInvHex, { bytes: null, label: 'blindFactorInv' })) % q;
  if (inv <= 1n) throw new Error('blindFactorInv out of range');
  const unblinded = modPow(evaluated, inv, p);
  return { tokenOutputHex: bigIntToFixedHex(unblinded, elementBytes) };
};

export const oprfDeriveCommitmentHex = async ({ tokenOutputHex, contextId, issuer }) => {
  const suiteId = issuer?.suiteId;
  const keyId = issuer?.keyId;
  const group = issuer?.group;
  if (!suiteId || !keyId || !group?.elementBytes) throw new Error('Missing issuer metadata');
  if (!contextId) throw new Error('contextId is required');

  const outHex = padHexToBytes(normalizeHex(tokenOutputHex, { bytes: null, label: 'tokenOutput' }), group.elementBytes);
  const outBytes = Uint8Array.from(outHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
  const prefix = new TextEncoder().encode(`paapv2|commitment|${suiteId}|${keyId}|${contextId}|`);
  const material = new Uint8Array(prefix.length + outBytes.length);
  material.set(prefix, 0);
  material.set(outBytes, prefix.length);
  return sha256HexBytes(material);
};
