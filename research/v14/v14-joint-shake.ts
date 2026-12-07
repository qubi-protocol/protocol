import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

const SEED_BITS = 256;
const OUTPUT_BYTES = 128;
const NONCES = [0, 1, 2, 3, 4, 5, 6];
const ROT = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const position = (x: number, y: number, z: number) => 64 * (x + 5 * y) + z;

interface Wire {
  form: bigint;
  samples: number;
}

interface Product {
  product: Wire;
  coordinate: number;
  site: number;
  lowWasLeft: boolean;
}

interface RoundStats {
  products: number;
  duplicates: number;
  crossPositionDuplicates: number;
  swappedFactorDuplicates: number;
  constantFolds: number;
  selfFolds: number;
}

function emptyStats(): RoundStats {
  return {
    products: 0, duplicates: 0, crossPositionDuplicates: 0, swappedFactorDuplicates: 0,
    constantFolds: 0, selfFolds: 0,
  };
}

class JointBooleanCircuit {
  readonly zero: Wire = { form: 0n, samples: 0 };
  readonly one: Wire;
  readonly seed: Wire[];
  readonly counts: RoundStats[] = [];
  secondRepresentatives: number[] | null = null;
  private readonly trackRepresentatives: boolean;
  private nextAtom = SEED_BITS + 1;
  private roundStart: number | null = null;
  private mostRecentAtomFloor = 0n;
  private products = new Map<bigint, Map<bigint, Product>>();
  private stats = emptyStats();
  private representatives: number[] | null = null;

  constructor(fixtures: readonly Buffer[], trackRepresentatives: boolean) {
    this.one = { form: 1n, samples: (1 << fixtures.length) - 1 };
    this.seed = Array.from({ length: SEED_BITS }, (_, bit) => ({
      form: 1n << BigInt(bit + 1),
      samples: fixtures.reduce((all, seed, index) => all | (((seed[bit >> 3] >> (bit & 7)) & 1) << index), 0),
    }));
    this.trackRepresentatives = trackRepresentatives;
  }

  beginRound() {
    this.mostRecentAtomFloor = this.roundStart === null ? 0n : (1n << BigInt(this.roundStart));
    this.roundStart = this.nextAtom;
    this.products = new Map();
    this.stats = emptyStats();
    this.counts.push(this.stats);
    this.representatives = this.trackRepresentatives && this.counts.length === 2 ? [] : null;
    if (this.representatives) this.secondRepresentatives = this.representatives;
  }

  xor(left: Wire, right: Wire): Wire {
    return { form: left.form ^ right.form, samples: left.samples ^ right.samples };
  }

  not(wire: Wire): Wire {
    return this.xor(wire, this.one);
  }

  and(left: Wire, right: Wire, coordinate: number, site: number): Wire {
    const leftConstant = left.form & 1n;
    const rightConstant = right.form & 1n;
    const u = leftConstant ? this.not(left) : left;
    const v = rightConstant ? this.not(right) : right;
    if (u.form === 0n || v.form === 0n) {
      this.stats.constantFolds++;
      if (u.form === 0n) return leftConstant ? right : this.zero;
      return rightConstant ? left : this.zero;
    }

    let product: Wire;
    if (u.form === v.form) {
      this.stats.selfFolds++;
      product = u;
    } else {
      const lowWasLeft = u.form < v.form;
      const [low, high] = lowWasLeft ? [u.form, v.form] : [v.form, u.form];
      // Every measured product uses a fresh atom from the previous layer,
      // which could not occur in any older product key. Check that assertion
      // before discarding old keys, so this is equivalent to global interning.
      assert(high >= this.mostRecentAtomFloor, 'a previous-round product key could recur');
      let byHigh = this.products.get(low);
      if (byHigh === undefined) {
        byHigh = new Map();
        this.products.set(low, byHigh);
      }
      const samples = u.samples & v.samples;
      const existing = byHigh.get(high);
      if (existing === undefined) {
        product = { form: 1n << BigInt(this.nextAtom++), samples };
        byHigh.set(high, { product, coordinate, site, lowWasLeft });
        if (this.representatives) this.representatives[site] = site;
        this.stats.products++;
      } else {
        product = existing.product;
        assert.equal(product.samples, samples);
        if (this.representatives) this.representatives[site] = existing.site;
        this.stats.duplicates++;
        if (coordinate !== existing.coordinate) this.stats.crossPositionDuplicates++;
        if (lowWasLeft !== existing.lowWasLeft) this.stats.swappedFactorDuplicates++;
      }
    }

    // (u+c)(v+d) = uv + du + cv + cd in characteristic two.
    if (rightConstant) product = this.xor(product, u);
    if (leftConstant) product = this.xor(product, v);
    if (leftConstant && rightConstant) product = this.not(product);
    return product;
  }
}

function initialState(circuit: JointBooleanCircuit, nonce: number): Wire[] {
  const padded = Buffer.alloc(200);
  padded[32] = nonce;
  padded[33] = 0x1f;
  padded[135] = 0x80;
  return Array.from({ length: 1600 }, (_, bit) => {
    if (bit < SEED_BITS) return circuit.seed[bit];
    return ((padded[bit >> 3] >> (bit & 7)) & 1) ? circuit.one : circuit.zero;
  });
}

function linearLayer(circuit: JointBooleanCircuit, state: readonly Wire[]): Wire[] {
  const columns = Array.from({ length: 5 }, () => Array<Wire>(64).fill(circuit.zero));
  const result = Array<Wire>(1600);
  for (let x = 0; x < 5; x++) {
    for (let y = 0; y < 5; y++) {
      for (let z = 0; z < 64; z++) columns[x][z] = circuit.xor(columns[x][z], state[position(x, y, z)]);
    }
  }
  for (let x = 0; x < 5; x++) {
    for (let z = 0; z < 64; z++) {
      const delta = circuit.xor(columns[(x + 4) % 5][z], columns[(x + 1) % 5][(z + 63) % 64]);
      for (let y = 0; y < 5; y++) {
        const output = position(y, (2 * x + 3 * y) % 5, (z + ROT[x][y]) % 64);
        result[output] = circuit.xor(state[position(x, y, z)], delta);
      }
    }
  }
  return result;
}

function nonlinearLayer(circuit: JointBooleanCircuit, state: readonly Wire[], iota: bigint, branch: number, outputBits: number): Wire[] {
  const result = Array<Wire>(outputBits);
  // Ascending site order makes each product representative its lowest site.
  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 5; x++) {
      for (let z = 0; z < 64; z++) {
        const output = position(x, y, z);
        if (output >= outputBits) continue;
        const left = state[position((x + 1) % 5, y, z)];
        const right = state[position((x + 2) % 5, y, z)];
        const chi = circuit.and(circuit.not(left), right, output, branch * 1600 + output);
        result[output] = circuit.xor(state[output], chi);
      }
    }
  }
  for (let z = 0; z < 64; z++) {
    if ((iota >> BigInt(z)) & 1n) result[z] = circuit.not(result[z]);
  }
  return result;
}

interface CompileOptions {
  trackRepresentatives?: boolean;
  squeezeOnly?: boolean;
}

function compile(
  fixtures: readonly Buffer[], nonces: readonly number[], rounds: number,
  { trackRepresentatives = false, squeezeOnly = false }: CompileOptions = {},
) {
  const circuit = new JointBooleanCircuit(fixtures, trackRepresentatives);
  let states = nonces.map((nonce) => initialState(circuit, nonce));
  for (const [index, iota] of RC.slice(0, rounds).entries()) {
    circuit.beginRound();
    const outputBits = squeezeOnly && index === RC.length - 1 ? 8 * OUTPUT_BYTES : 1600;
    states = states.map((state, branch) => nonlinearLayer(circuit, linearLayer(circuit, state), iota, branch, outputBits));
  }
  const finalSamples = states.map((state) => state.map((wire) => wire.samples));
  return { stats: circuit.counts, finalSamples, secondRepresentatives: circuit.secondRepresentatives };
}

function nativeChecks(fixtures: readonly Buffer[], outputs: readonly (readonly number[])[]): number {
  let matched = 0;
  for (const [fixtureIndex, seed] of fixtures.entries()) {
    for (const nonce of NONCES) {
      const actual = Buffer.alloc(OUTPUT_BYTES);
      for (let bit = 0; bit < 8 * OUTPUT_BYTES; bit++) {
        actual[bit >> 3] |= ((outputs[nonce][bit] >> fixtureIndex) & 1) << (bit & 7);
      }
      const expected = createHash('shake256', { outputLength: OUTPUT_BYTES })
        .update(seed).update(Buffer.from([nonce])).digest();
      assert.deepEqual(actual, expected, 'joint symbolic circuit vs native SHAKE256');
      matched++;
    }
  }
  return matched;
}

const arguments_ = process.argv.slice(2);
const trackRepresentatives = arguments_.includes('--round-two-map');
const squeezeOnly = arguments_.includes('--squeeze-only');
const positional = arguments_.filter((argument) => !['--round-two-map', '--squeeze-only'].includes(argument));
const [roundsArgument, ...unknownArguments] = positional;
assert.equal(unknownArguments.length, 0, 'usage: node v14-joint-shake.ts [rounds] [--round-two-map] [--squeeze-only]');
const rounds = roundsArgument === undefined ? RC.length : Number(roundsArgument);
assert(Number.isInteger(rounds) && rounds >= 1 && rounds <= RC.length, 'rounds must be in [1, 24]');
assert(!trackRepresentatives || rounds >= 2, 'round-two map requires at least two rounds');
assert(!squeezeOnly || rounds === RC.length, 'squeezing requires all 24 rounds');
const fixtures = [Buffer.alloc(32), Buffer.alloc(32, 0xff)];
for (let index = 0; index < 8; index++) {
  fixtures.push(createHash('sha256').update(`qubi-v14-joint-shake-${index}`).digest());
}
const joint = compile(fixtures, NONCES, rounds, { trackRepresentatives, squeezeOnly });
const isolated = NONCES.map((nonce) => compile(fixtures, [nonce], rounds, { squeezeOnly }));
for (const nonce of NONCES) {
  assert.deepEqual(joint.finalSamples[nonce], isolated[nonce].finalSamples[0], 'joint vs isolated normalized circuits');
}
const rows = joint.stats.map((counts, index) => ({
  round: index + 1,
  isolatedProducts: isolated.reduce((sum, result) => sum + result.stats[index].products, 0),
  jointProducts: counts.products,
  jointDuplicates: counts.duplicates,
  jointCrossPositionDuplicates: counts.crossPositionDuplicates,
  jointSwappedFactorDuplicates: counts.swappedFactorDuplicates,
  jointConstantAndSelfFolds: counts.constantFolds + counts.selfFolds,
}));
assert.equal(rows[0].jointProducts, 1600);
if (rounds > 1) assert(rows[1].jointProducts <= 3086);
if (trackRepresentatives) {
  assert(joint.secondRepresentatives);
  assert.equal(joint.secondRepresentatives.length, NONCES.length * 1600);
  for (const [site, representative] of joint.secondRepresentatives.entries()) {
    assert(Number.isInteger(representative) && representative <= site);
  }
}

process.stdout.write(`${JSON.stringify({
  nodeVersion: process.version,
  rounds,
  outputScope: squeezeOnly ? '128 squeezed bytes per branch' : 'complete round state per branch',
  outputBitsPerBranch: joint.finalSamples[0].length,
  prunedFinalRoundAndSites: squeezeOnly ? NONCES.length * (1600 - 8 * OUTPUT_BYTES) : 0,
  fixtureSeeds: fixtures.length,
  jointMatchesIsolatedBranches: fixtures.length * NONCES.length,
  nativeShake256Matches: rounds === RC.length ? nativeChecks(fixtures, joint.finalSamples) : null,
  totalIsolatedAndProducts: rows.reduce((sum, row) => sum + row.isolatedProducts, 0),
  totalJointAndProducts: rows.reduce((sum, row) => sum + row.jointProducts, 0),
  rows,
  ...(trackRepresentatives ? { secondRoundRepresentatives: joint.secondRepresentatives } : {}),
}, null, 2)}\n`);
