const express = require('express');
const crypto = require('crypto');

const paap = require('../../paapv2-server/src/index');

function createInMemoryIssuanceStore() {
  const codes = new Map(); // codeHash -> { used: boolean, expiresAt: Date }

  return {
    put(rawCode, { expiresAt }) {
      const codeHash = crypto.createHash('sha256').update(rawCode).digest('hex');
      codes.set(codeHash, { used: false, expiresAt: expiresAt ? new Date(expiresAt) : null });
      return codeHash;
    },
    consume(rawCode) {
      const codeHash = crypto.createHash('sha256').update(rawCode).digest('hex');
      const entry = codes.get(codeHash);
      if (!entry) return { ok: false, reason: 'not_found' };
      if (entry.used) return { ok: false, reason: 'used' };
      if (entry.expiresAt && entry.expiresAt.getTime() <= Date.now()) return { ok: false, reason: 'expired' };
      entry.used = true;
      codes.set(codeHash, entry);
      return { ok: true };
    }
  };
}

function createInMemoryNullifierStore() {
  const spent = new Set(); // `${keyId}:${surveyId}:${nullifier}`
  return {
    async insert({ surveyId, keyId, nullifier }) {
      const k = `${keyId}:${surveyId}:${nullifier}`;
      if (spent.has(k)) return { ok: false, reason: 'spent' };
      spent.add(k);
      return { ok: true };
    }
  };
}

function createInMemoryCapabilityStore() {
  const tokens = new Map(); // token -> { expiresAt }
  return {
    issue({ ttlMs = 24 * 60 * 60 * 1000 } = {}) {
      const token = crypto.randomUUID();
      tokens.set(token, { expiresAt: Date.now() + ttlMs });
      return { token, expiresAt: new Date(Date.now() + ttlMs).toISOString() };
    },
    consume(token) {
      const entry = tokens.get(token);
      if (!entry) return { ok: false, reason: 'not_found' };
      if (entry.expiresAt <= Date.now()) {
        tokens.delete(token);
        return { ok: false, reason: 'expired' };
      }
      tokens.delete(token);
      return { ok: true };
    }
  };
}

/**
 * Issuer router for PAAP v2.
 *
 * Endpoints (issuer-operated):
 * - GET  /issuer
 * - POST /issue    { issuanceCode, blinded }
 */
function createPaapV2IssuerRouter(options = {}) {
  const router = express.Router();

  const issuanceStore = options.issuanceStore || createInMemoryIssuanceStore();
  const maxBundleSize = Number(options.maxBundleSize || 20);

  router.get('/issuer', (req, res) => {
    try {
      res.status(200).json(paap.getIssuerInfo());
    } catch (e) {
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/issue', async (req, res) => {
    try {
      const { issuanceCode } = req.body || {};
      const blinded = (req.body || {}).blinded || (req.body || {}).blindedCommitment || (req.body || {}).blindedElement;
      if (!issuanceCode || !blinded) {
        return res.status(400).json({ error: 'issuanceCode and blinded are required' });
      }

      const consumed = await issuanceStore.consume(issuanceCode);
      if (!consumed.ok) {
        return res.status(401).json({ error: 'Invalid or already-used issuance code' });
      }

      const { suiteId } = paap.getIssuerInfo();
      if (suiteId === paap.SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
        const { keyId, blindSignatureHex } = paap.rsabssaBlindSign({ blindedMessageHex: blinded });
        return res.status(201).json({ suiteId, keyId, evaluated: blindSignatureHex });
      }
      if (suiteId === paap.SUITES.DEMO_RAW_RSA_2048_SHA256) {
        const { keyId, blindSignatureHex } = paap.signBlinded(blinded);
        return res.status(201).json({ suiteId, keyId, evaluated: blindSignatureHex });
      }
      if (suiteId === paap.SUITES.OPRF_MODP14_SHA256) {
        const { keyId, evaluatedElementHex } = paap.oprfEvaluateBlinded({ blindedElementHex: blinded });
        return res.status(201).json({ suiteId, keyId, evaluated: evaluatedElementHex });
      }
      return res.status(500).json({ error: 'Unsupported suite' });
    } catch (e) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.post('/issue_bundle', async (req, res) => {
    try {
      const { issuanceCode } = req.body || {};
      const blindedList = (req.body || {}).blindedList || (req.body || {}).blinded || [];
      if (!issuanceCode || !Array.isArray(blindedList) || blindedList.length === 0) {
        return res.status(400).json({ error: 'issuanceCode and blindedList are required' });
      }
      if (blindedList.length > maxBundleSize) {
        return res.status(400).json({ error: `blindedList exceeds max bundle size (${maxBundleSize})` });
      }

      const consumed = await issuanceStore.consume(issuanceCode);
      if (!consumed.ok) {
        return res.status(401).json({ error: 'Invalid or already-used issuance code' });
      }

      const { suiteId, keyId } = paap.getIssuerInfo();
      if (suiteId === paap.SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
        const evaluatedList = blindedList.map((blinded) => paap.rsabssaBlindSign({ blindedMessageHex: blinded }).blindSignatureHex);
        return res.status(201).json({ suiteId, keyId, evaluatedList });
      }
      if (suiteId === paap.SUITES.DEMO_RAW_RSA_2048_SHA256) {
        const evaluatedList = blindedList.map((blinded) => paap.signBlinded(blinded).blindSignatureHex);
        return res.status(201).json({ suiteId, keyId, evaluatedList });
      }
      if (suiteId === paap.SUITES.OPRF_MODP14_SHA256) {
        return res.status(501).json({ error: 'issue_bundle not supported for this suite' });
      }

      return res.status(500).json({ error: 'Unsupported suite' });
    } catch (e) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return {
    router,
    issuanceStore
  };
}

/**
 * Service router for PAAP v2.
 *
 * Endpoints (service-operated):
 * - POST /redeem   { issuerId?, contextId, credential: { keyId?, ... } }
 *
 * Separable deployments SHOULD provide `resolveIssuerInfo` so the service can verify without issuer secrets.
 */
function createPaapV2ServiceRouter(options = {}) {
  const router = express.Router();

  const nullifierStore = options.nullifierStore || createInMemoryNullifierStore();
  const capabilityStore = options.capabilityStore || createInMemoryCapabilityStore();
  const allowInseparableOprf = options.allowInseparableOprf === true;

  const resolveIssuerInfo = options.resolveIssuerInfo || (async ({ issuerId } = {}) => {
    const info = paap.getIssuerInfo();
    if (issuerId && issuerId !== info.issuerId) throw new Error('Unknown issuerId');
    return info;
  });

  router.post('/redeem', async (req, res) => {
    try {
      const body = req.body || {};
      const issuerId = body.issuerId || body.tenantId;
      const contextId = body.contextId || body.surveyId || 'default';
      const credential = body.credential || {};

      const issuerInfo = await resolveIssuerInfo({ issuerId });
      const suiteId = issuerInfo?.suiteId;
      const effectiveIssuerId = issuerInfo?.issuerId || issuerId;
      if (!suiteId || !effectiveIssuerId) return res.status(500).json({ error: 'Issuer info unavailable' });

      if (suiteId === paap.SUITES.DEMO_RAW_RSA_2048_SHA256) {
        if (!credential.commitment || !credential.signature) {
          return res.status(400).json({ error: 'credential.commitment and credential.signature are required' });
        }
        const expectedKeyId = credential.keyId || issuerInfo.keyId;
        if (!expectedKeyId || expectedKeyId !== issuerInfo.keyId) return res.status(401).json({ error: 'Invalid keyId' });

        const ok = paap.verifyCommitmentSignatureWithPublicJwk(
          credential.commitment,
          credential.signature,
          issuerInfo.publicJwk
        );
        if (!ok) return res.status(401).json({ error: 'Invalid credential' });

        const nullifier = paap.computeNullifierHexScoped({
          commitmentHex: credential.commitment,
          contextId,
          issuerId: effectiveIssuerId,
          keyId: expectedKeyId,
          suiteId
        });
        const inserted = await nullifierStore.insert({ surveyId: contextId, keyId: expectedKeyId, nullifier });
        if (!inserted.ok) return res.status(409).json({ error: 'Credential already redeemed' });

        const issued = capabilityStore.issue();
        return res.status(201).json({ submissionToken: issued.token, expiresAt: issued.expiresAt });
      }

      if (suiteId === paap.SUITES.PP_0X0002_RSABSSA_SHA384_PSS_2048) {
        if (!credential.commitment || !credential.signature) {
          return res.status(400).json({ error: 'credential.commitment and credential.signature are required' });
        }
        const expectedKeyId = credential.keyId || issuerInfo.keyId;
        if (!expectedKeyId || expectedKeyId !== issuerInfo.keyId) return res.status(401).json({ error: 'Invalid keyId' });

        const message = paap.computeCredentialMessageBytesV1({
          suiteId,
          issuerId: effectiveIssuerId,
          keyId: expectedKeyId,
          contextId,
          commitmentHex: credential.commitment
        });
        const ok = paap.rsabssaVerify({ message, signatureHex: credential.signature, publicJwk: issuerInfo.publicJwk });
        if (!ok) return res.status(401).json({ error: 'Invalid credential' });

        const nullifier = paap.computeNullifierHexScoped({
          commitmentHex: credential.commitment,
          contextId,
          issuerId: effectiveIssuerId,
          keyId: expectedKeyId,
          suiteId
        });
        const inserted = await nullifierStore.insert({ surveyId: contextId, keyId: expectedKeyId, nullifier });
        if (!inserted.ok) return res.status(409).json({ error: 'Credential already redeemed' });

        const issued = capabilityStore.issue();
        return res.status(201).json({ submissionToken: issued.token, expiresAt: issued.expiresAt });
      }

      if (suiteId === paap.SUITES.OPRF_MODP14_SHA256) {
        if (!allowInseparableOprf) {
          return res.status(501).json({ error: 'Suite not supported by separable service (requires issuer secrets)' });
        }

        if (!credential.tokenInput || !credential.tokenOutput) {
          return res.status(400).json({ error: 'credential.tokenInput and credential.tokenOutput are required' });
        }
        const expectedKeyId = credential.keyId || issuerInfo.keyId || paap.getOprfKeyMaterialModp14().keyId;
        const ok = paap.oprfVerifyToken({
          tokenInputHex: credential.tokenInput,
          tokenOutputHex: credential.tokenOutput,
          contextId,
          suiteId,
          keyId: expectedKeyId
        });
        if (!ok) return res.status(401).json({ error: 'Invalid credential' });

        const commitmentHex = paap.oprfDeriveCommitmentHexFromTokenOutput({
          tokenOutputHex: credential.tokenOutput,
          contextId,
          suiteId,
          keyId: expectedKeyId
        });
        const nullifier = paap.computeNullifierHexScoped({
          commitmentHex,
          contextId,
          issuerId: effectiveIssuerId,
          keyId: expectedKeyId,
          suiteId
        });
        const inserted = await nullifierStore.insert({ surveyId: contextId, keyId: expectedKeyId, nullifier });
        if (!inserted.ok) return res.status(409).json({ error: 'Credential already redeemed' });

        const issued = capabilityStore.issue();
        return res.status(201).json({ submissionToken: issued.token, expiresAt: issued.expiresAt });
      }

      return res.status(500).json({ error: 'Unsupported suite' });
    } catch (e) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  return { router, nullifierStore, capabilityStore };
}

/**
 * Backwards-compatible monolith router (Issuer + Service in one process).
 */
function createPaapV2Router(options = {}) {
  const router = express.Router();

  const issuer = createPaapV2IssuerRouter({ issuanceStore: options.issuanceStore });
  const service = createPaapV2ServiceRouter({
    nullifierStore: options.nullifierStore,
    capabilityStore: options.capabilityStore,
    resolveIssuerInfo: options.resolveIssuerInfo,
    allowInseparableOprf: options.allowInseparableOprf !== false
  });

  router.use(issuer.router);
  router.use(service.router);

  return {
    router,
    issuanceStore: issuer.issuanceStore,
    nullifierStore: service.nullifierStore,
    capabilityStore: service.capabilityStore
  };
}

module.exports = {
  createPaapV2Router,
  createPaapV2IssuerRouter,
  createPaapV2ServiceRouter,
  createInMemoryIssuanceStore,
  createInMemoryNullifierStore,
  createInMemoryCapabilityStore
};
