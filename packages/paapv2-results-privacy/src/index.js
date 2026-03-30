const crypto = require('crypto');

function clampNumber(x, { min = -Infinity, max = Infinity } = {}) {
  const n = Number(x);
  if (!Number.isFinite(n)) throw new Error('Expected finite number');
  return Math.min(max, Math.max(min, n));
}

function randomUnitInterval() {
  // [0, 1)
  const buf = crypto.randomBytes(8);
  const x = buf.readBigUInt64BE(0);
  return Number(x) / 2 ** 64;
}

function laplaceNoise({ scale }) {
  const b = clampNumber(scale, { min: 0 });
  if (b === 0) return 0;
  // Inverse CDF sampling with U in (-0.5, 0.5)
  const u = randomUnitInterval() - 0.5;
  const s = u < 0 ? -1 : 1;
  return -s * b * Math.log(1 - 2 * Math.abs(u));
}

/**
 * Release a count with basic cohort thresholding and optional Laplace noise.
 *
 * - If `count < k`, do not release.
 * - If `epsilon` is provided (>0), add Laplace noise with scale = 1/epsilon.
 */
function releaseCount({ count, k = 10, epsilon = null }) {
  const c = Math.floor(clampNumber(count, { min: 0 }));
  const kk = Math.floor(clampNumber(k, { min: 1 }));
  if (c < kk) return { released: false, reason: 'below_threshold', count: null };

  if (epsilon == null) return { released: true, count: c, noisyCount: c, epsilon: null };

  const e = clampNumber(epsilon, { min: 1e-9 });
  const noisy = Math.max(0, Math.round(c + laplaceNoise({ scale: 1 / e })));
  return { released: true, count: c, noisyCount: noisy, epsilon: e };
}

module.exports = {
  releaseCount
};

