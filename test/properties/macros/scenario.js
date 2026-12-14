const ref = require('./../../bips/macros/reference');

const ecdsaSigHashes = [undefined, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const kinds = [
  'musig_key',
  'musig_leaf',
  'musig_multi',
  'musig_root',
  'p2wpkh',
  'single_key',
];
const keyPoolSize = 8;
const states = ['fresh', 'nonces', 'partial', 'complete', 'signed', 'bare'];
const maxInputs = 5;
const taprootSigHashes = [undefined, 0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

// Pick an element of a list with the random source
const pick = (random, list) => list[Math.floor(random() * list.length)];

// A seeded source of random numbers in [0, 1), so a case reproduces exactly
const seededRandom = seed => {
  let state = seed >>> 0;

  // mulberry32
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;

    let t = state;

    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);

    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

/** Generate a random PSBT scenario from a seed

  Inputs spend MuSig2 key spends, MuSig2 leaves, MuSig2 leaves that another
  key signs too, MuSig2 keys with a script tree, single key spends and P2WPKH
  outputs, with random participants, sighash types, knowledge of spent
  outputs, signing states, and fields from keys that aren't participants.

  {
    seed: <Seed Number>
  }

  @returns
  {
    inputs: [{
      has_stray: <Has Fields From a Key That Is Not a Participant Bool>
      is_known: <Spent Output Is Known Bool>
      kind: <Input Kind String>
      participants: [<Key Pool Index Number>]
      sighash: <Sighash Type Number>
      state: <Signing State String>
    }]
    outputs: <Outputs Count Number>
    seed: <Seed Number>
  }
*/
module.exports = ({seed}) => {
  const random = seededRandom(seed);

  // Swarm testing: each scenario uses a random subset of the options, so
  // rare combinations of them come up more often than with every option
  const subsetOf = list => {
    const subset = list.filter(() => random() < 0.5);

    return !subset.length ? [pick(random, list)] : subset;
  };

  const scenarioKinds = subsetOf(kinds);
  const scenarioStates = subsetOf(states);
  const scenarioTaprootSigHashes = subsetOf(taprootSigHashes);
  const scenarioEcdsaSigHashes = subsetOf(ecdsaSigHashes);
  const unknownRate = pick(random, [0, 0.35, 0.7]);

  const count = 1 + Math.floor(random() * maxInputs);

  const inputs = Array.from({length: count}).map(() => {
    const kind = pick(random, scenarioKinds);

    const isMusig = kind.startsWith('musig');

    // MuSig2 inputs have two or three participants from the key pool
    const pool = Array.from({length: keyPoolSize}).map((_, i) => i);

    const participants = !isMusig ? [pick(random, pool)] : pool
      .map(n => ({n, order: random()}))
      .sort((a, b) => a.order - b.order)
      .slice(0, 2 + Math.floor(random() * 2))
      .map(({n}) => n);

    const sighashes = kind === 'p2wpkh' ?
      scenarioEcdsaSigHashes :
      scenarioTaprootSigHashes;

    return {
      kind,
      participants,
      has_stray: isMusig && random() < 0.2,
      is_known: random() >= unknownRate,
      sighash: pick(random, sighashes),
      state: pick(random, scenarioStates),
    };
  });

  // There is an output for every input, so SIGHASH_SINGLE always has one
  const outputs = count + Math.floor(random() * 2);

  return {inputs, outputs, seed};
};

// The first key of the pool that isn't a participant of an input
const otherKeyIndexOf = input => {
  return Array.from({length: keyPoolSize})
    .map((_, i) => i)
    .find(i => !input.participants.includes(i));
};

// The keys that sign an input: its participants, and the other key of a leaf
// that checks another key
const signersOf = input => {
  const hasOther = ['musig_multi', 'musig_root'].includes(input.kind);

  const other = hasOther ? [otherKeyIndexOf(input)] : [];

  return [...input.participants, ...other];
};

module.exports.keyOf = index => ref.keyPair(index + 1);
module.exports.keyPoolSize = keyPoolSize;
module.exports.otherKeyIndexOf = otherKeyIndexOf;
module.exports.signersOf = signersOf;
