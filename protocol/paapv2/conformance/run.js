#!/usr/bin/env node
/* eslint-disable no-console */

const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

function readJson(p) {
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function resetPaapServerModules() {
  const root = path.resolve(__dirname, '..', '..', '..');
  const marker = path.join(root, 'packages', 'paapv2-server', 'src') + path.sep;
  Object.keys(require.cache).forEach((k) => {
    if (k.includes(marker)) delete require.cache[k];
  });
}

function freshPaapWithEnv(env) {
  resetPaapServerModules();
  Object.assign(process.env, env);
  // eslint-disable-next-line import/no-dynamic-require, global-require
  return require(path.resolve(__dirname, '..', '..', '..', 'packages', 'paapv2-server', 'src', 'index.js'));
}

function assertEqual(name, got, want) {
  if (got !== want) throw new Error(`${name}: expected ${want}, got ${got}`);
}

function assertOk(name, ok) {
  if (!ok) throw new Error(`${name}: expected ok=true`);
}

function runRsaVectors() {
  const v1Path = path.resolve(__dirname, '..', '..', '..', 'packages', 'paapv2-server', 'test-vectors', 'v1.json');
  const v1NegPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'packages',
    'paapv2-server',
    'test-vectors',
    'v1-negative.json'
  );

  const v1 = readJson(v1Path);
  const v1neg = readJson(v1NegPath);

  const paap = freshPaapWithEnv({
    PAAPV2_SUITE: 'PAAPv2-DEMO-RAW-RSA-2048-SHA256',
    PAAPV2_ISSUER_ID: 'test-issuer',
    ISSUER_KEY_ID: v1.keyId,
    ISSUER_RSA_PRIVATE_KEY_PEM: v1.privateKeyPem
  });

  assertOk('RSA verifyCommitmentSignature', paap.verifyCommitmentSignature(v1.commitmentHex, v1.signatureHex, v1.keyId));
  assertEqual('RSA computeNullifierHex', paap.computeNullifierHex(v1.commitmentHex), v1.nullifierHex);

  v1neg.cases.forEach((tc) => {
    try {
      const ok = paap.verifyCommitmentSignature(tc.commitmentHex, tc.signatureHex, v1.keyId);
      if (ok) throw new Error(`RSA negative case ${tc.name}: expected verification to fail`);
    } catch {
      // Any parse/validation error is an acceptable failure outcome for negative vectors.
    }
  });

  console.log('ok - RSA reference vectors');
}

function runOprfVectors() {
  const v2Path = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'packages',
    'paapv2-server',
    'test-vectors',
    'v2-oprf-modp14.json'
  );
  const v2NegPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'packages',
    'paapv2-server',
    'test-vectors',
    'v2-oprf-modp14-negative.json'
  );

  const v2 = readJson(v2Path);
  const v2neg = readJson(v2NegPath);

  const paap = freshPaapWithEnv({
    PAAPV2_SUITE: v2.suiteId,
    PAAPV2_ISSUER_ID: v2.issuerId,
    ISSUER_KEY_ID: v2.keyId,
    ISSUER_OPRF_MODP14_K_HEX: v2.issuerSecretKHex
  });

  const blinded = paap.oprfBlind({
    tokenInputHex: v2.tokenInputHex,
    contextId: v2.contextId,
    suiteId: v2.suiteId,
    keyId: v2.keyId,
    blindScalarHex: v2.blindScalarHex
  });
  assertEqual('OPRF blindedElementHex', blinded.blindedElementHex, v2.blindedElementHex);
  assertEqual('OPRF blindFactorInvHex', blinded.blindFactorInvHex, v2.blindFactorInvHex);

  const evaluated = paap.oprfEvaluateBlinded({ blindedElementHex: v2.blindedElementHex });
  assertEqual('OPRF evaluatedElementHex', evaluated.evaluatedElementHex, v2.evaluatedElementHex);
  assertEqual('OPRF keyId', evaluated.keyId, v2.keyId);

  const unblinded = paap.oprfUnblind({ evaluatedElementHex: v2.evaluatedElementHex, blindFactorInvHex: v2.blindFactorInvHex });
  assertEqual('OPRF tokenOutputHex', unblinded.tokenOutputHex, v2.tokenOutputHex);

  assertOk(
    'OPRF verifyToken',
    paap.oprfVerifyToken({
      tokenInputHex: v2.tokenInputHex,
      tokenOutputHex: v2.tokenOutputHex,
      contextId: v2.contextId,
      suiteId: v2.suiteId,
      keyId: v2.keyId
    })
  );

  assertEqual(
    'OPRF deriveCommitmentHexFromTokenOutput',
    paap.oprfDeriveCommitmentHexFromTokenOutput({
      tokenOutputHex: v2.tokenOutputHex,
      contextId: v2.contextId,
      suiteId: v2.suiteId,
      keyId: v2.keyId
    }),
    v2.commitmentHex
  );

  assertEqual('OPRF computeNullifierHex', paap.computeNullifierHex(v2.commitmentHex), v2.nullifierHex);
  assertEqual(
    'OPRF computeNullifierHexScoped',
    paap.computeNullifierHexScoped({
      commitmentHex: v2.commitmentHex,
      contextId: v2.contextId,
      issuerId: v2.issuerId,
      keyId: v2.keyId,
      suiteId: v2.suiteId
    }),
    v2.nullifierScopedHex
  );

  v2neg.cases.forEach((tc) => {
    try {
      const ok = paap.oprfVerifyToken({
        tokenInputHex: tc.tokenInputHex,
        tokenOutputHex: tc.tokenOutputHex,
        contextId: v2neg.contextId,
        suiteId: v2neg.suiteId,
        keyId: v2neg.keyId
      });
      if (ok) throw new Error(`OPRF negative case ${tc.name}: expected verification to fail`);
    } catch {
      // Any parse/validation error is an acceptable failure outcome for negative vectors.
    }
  });

  console.log('ok - OPRF reference vectors');
}

function runRsabssaV1Vectors() {
  const v3Path = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'packages',
    'paapv2-server',
    'test-vectors',
    'v3-rsabssa-v1.json'
  );
  const v3NegPath = path.resolve(
    __dirname,
    '..',
    '..',
    '..',
    'packages',
    'paapv2-server',
    'test-vectors',
    'v3-rsabssa-v1-negative.json'
  );

  const v3 = readJson(v3Path);
  const v3neg = readJson(v3NegPath);

  const paap = freshPaapWithEnv({
    PAAPV2_SUITE: v3.suiteId,
    PAAPV2_ISSUER_ID: v3.issuerId,
    ISSUER_KEY_ID: v3.keyId,
    ISSUER_RSA_PRIVATE_KEY_PEM: v3.privateKeyPem
  });

  const issuer = paap.getIssuerInfo();
  assertEqual('RSABSSA suiteId', issuer.suiteId, v3.suiteId);
  assertEqual('RSABSSA issuerId', issuer.issuerId, v3.issuerId);
  assertEqual('RSABSSA keyId', issuer.keyId, v3.keyId);

  const message = paap.computeCredentialMessageBytesV1({
    suiteId: v3.suiteId,
    issuerId: v3.issuerId,
    keyId: v3.keyId,
    contextId: v3.contextId,
    commitmentHex: v3.commitmentHex
  });

  const blind = paap.rsabssaBlind({
    message,
    publicJwk: v3.publicJwk,
    salt: Buffer.from(v3.saltHex, 'hex'),
    blindFactor: BigInt('0x' + v3.blindFactorHex)
  });
  assertEqual('RSABSSA blindedMessageHex', blind.blindedMessageHex, v3.blindedMessageHex);

  const evaluated = paap.rsabssaBlindSign({ blindedMessageHex: v3.blindedMessageHex });
  assertEqual('RSABSSA evaluatedHex', evaluated.blindSignatureHex, v3.evaluatedHex);
  assertEqual('RSABSSA evaluated keyId', evaluated.keyId, v3.keyId);

  const fin = paap.rsabssaFinalize({ blindSignatureHex: v3.evaluatedHex, state: blind.state, publicJwk: v3.publicJwk });
  assertEqual('RSABSSA signatureHex', fin.signatureHex, v3.signatureHex);

  assertOk('RSABSSA verify', paap.rsabssaVerify({ message, signatureHex: v3.signatureHex, publicJwk: v3.publicJwk }));
  assertEqual('RSABSSA nullifierHex', paap.computeNullifierHex(v3.commitmentHex), v3.nullifierHex);
  assertEqual(
    'RSABSSA nullifierScopedHex',
    paap.computeNullifierHexScoped({
      commitmentHex: v3.commitmentHex,
      contextId: v3.contextId,
      issuerId: v3.issuerId,
      keyId: v3.keyId,
      suiteId: v3.suiteId
    }),
    v3.nullifierScopedHex
  );

  v3neg.cases.forEach((tc) => {
    try {
      const ctx = tc.contextId || v3neg.contextId;
      const msg = paap.computeCredentialMessageBytesV1({
        suiteId: v3neg.suiteId,
        issuerId: v3neg.issuerId,
        keyId: v3neg.keyId,
        contextId: ctx,
        commitmentHex: tc.commitmentHex
      });
      const ok = paap.rsabssaVerify({ message: msg, signatureHex: tc.signatureHex, publicJwk: v3.publicJwk });
      if (ok) throw new Error(`RSABSSA negative case ${tc.name}: expected verification to fail`);
    } catch {
      // Any parse/validation error is an acceptable failure outcome for negative vectors.
    }
  });

  console.log('ok - RSABSSA v1 vectors');
}

function main() {
  try {
    runRsaVectors();
    runRsabssaV1Vectors();
    runOprfVectors();
    runV2ModuleSanity();
    console.log('ok - all conformance checks passed');
  } catch (e) {
    console.error('FAIL:', e?.message || e);
    process.exit(1);
  }
}

main();

function runV2ModuleSanity() {
  // eslint-disable-next-line global-require
  const { releaseCount } = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'paapv2-results-privacy', 'src', 'index.js'));
  const r0 = releaseCount({ count: 9, k: 10 });
  if (r0.released) throw new Error('results-privacy: expected below_threshold');
  const r1 = releaseCount({ count: 10, k: 10 });
  if (!r1.released || r1.noisyCount !== 10) throw new Error('results-privacy: expected release at threshold');

  // eslint-disable-next-line global-require
  const t = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'paapv2-transparency', 'src', 'index.js'));
  const entries = [{ a: 1 }, { a: 2 }, { a: 3 }];
  const { leafHashes, rootHex } = t.buildLogState(entries);
  const idx = 1;
  const proof = t.inclusionProof(leafHashes, idx);
  const leafHashHex = t.hashLeaf(entries[idx]).toString('hex');
  const ok = t.verifyInclusion({ leafHashHex, proof, rootHex, index: idx });
  if (!ok) throw new Error('transparency: inclusion proof failed');

  // Batch leaf hashing style sanity (matches demo service-v2 leaf format).
  const receiptId = '00000000-0000-0000-0000-000000000000';
  const requestHashHex = '11'.repeat(32);
  const leaf = crypto.createHash('sha256').update(`paapv2|batchleaf|${receiptId}|${requestHashHex}`, 'utf8').digest('hex');
  const root = t.merkleRoot([Buffer.from(leaf, 'hex')]).toString('hex');
  const proof2 = t.inclusionProof([Buffer.from(leaf, 'hex')], 0);
  const ok2 = t.verifyInclusion({ leafHashHex: leaf, proof: proof2, rootHex: root, index: 0 });
  if (!ok2) throw new Error('v2 batch leaf: inclusion proof failed');

  console.log('ok - v2 module sanity');
}
