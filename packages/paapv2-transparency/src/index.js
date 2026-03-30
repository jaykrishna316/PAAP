const crypto = require('crypto');
const fs = require('fs');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function hashLeaf(obj) {
  const canon = Buffer.from(JSON.stringify(obj));
  return sha256(Buffer.concat([Buffer.from('paapv2-log-leaf|', 'utf8'), canon]));
}

function hashNode(left, right) {
  return sha256(Buffer.concat([Buffer.from('paapv2-log-node|', 'utf8'), left, right]));
}

function merkleRoot(hashes) {
  if (hashes.length === 0) return sha256(Buffer.from('paapv2-log-empty', 'utf8'));
  let level = hashes.slice();
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] || level[i];
      next.push(hashNode(left, right));
    }
    level = next;
  }
  return level[0];
}

function inclusionProof(hashes, index) {
  if (index < 0 || index >= hashes.length) throw new Error('index out of range');
  const proof = [];
  let idx = index;
  let level = hashes.slice();
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const pairIndex = isRight ? idx - 1 : idx + 1;
    const sibling = level[pairIndex] || level[idx];
    proof.push({ siblingHex: sibling.toString('hex'), side: isRight ? 'left' : 'right' });

    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] || level[i];
      next.push(hashNode(left, right));
    }
    idx = Math.floor(idx / 2);
    level = next;
  }
  return proof;
}

function verifyInclusion({ leafHashHex, proof, rootHex, index }) {
  let h = Buffer.from(leafHashHex, 'hex');
  let idx = index;
  for (const p of proof) {
    const sib = Buffer.from(p.siblingHex, 'hex');
    if (idx % 2 === 1) {
      // right child
      h = hashNode(sib, h);
    } else {
      h = hashNode(h, sib);
    }
    idx = Math.floor(idx / 2);
  }
  return h.toString('hex') === rootHex;
}

function appendJsonl(filePath, obj) {
  fs.appendFileSync(filePath, JSON.stringify(obj) + '\n', 'utf8');
}

function readJsonl(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, 'utf8');
  return raw
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

function buildLogState(entries) {
  const leafHashes = entries.map((e) => hashLeaf(e));
  const root = merkleRoot(leafHashes);
  return { leafHashes, rootHex: root.toString('hex') };
}

module.exports = {
  hashLeaf,
  merkleRoot,
  inclusionProof,
  verifyInclusion,
  appendJsonl,
  readJsonl,
  buildLogState
};

