// Taproot spends of MuSig2 aggregate keys, in each of the ways that BIP 373
// says an aggregate key can be involved in an output, with the values that
// the BIP texts say signers use for them

const {decodePsbt} = require('./../../../');
const {updatePsbt} = require('./../../../');

const flows = require('./flows');
const ref = require('./reference');

const value = 100000;
const xOnlyOf = key => key.slice(2);

// Spends of the aggregate key of participants made from seed numbers
const setOf = seeds => {
  // Participants of the aggregate keys, with an unrelated key
  const keys = seeds.map(ref.keyPair);
  const other = ref.keyPair(seeds.join(':'));
  const pks = keys.map(n => n.public_key);
  const aggregate = ref.keyAgg(pks).point.toString('hex');

  // A key derived from the aggregate key with BIP 328
  const derived = path => ref.derive({
    path,
    chain_code: ref.musig2ChainCode,
    public_key: aggregate,
  });

  const plain = tweaks => tweaks.map(tweak => ({tweak, is_xonly: false}));

  // A script tree of a leaf checking a key and a leaf of the unrelated key
  const treeOf = ({internal_key, key}) => {
    const script = `20${xOnlyOf(key)}ac`;
    const sibling = `20${xOnlyOf(other.public_key)}ac`;
    const hash = ref.tapLeafHash(script);
    const root = ref.tapBranch(hash, ref.tapLeafHash(sibling));
    const output = ref.taprootOutput({internal_key, root});

    return {
      hash,
      output,
      root,
      leaf: {
        control_block: ref.controlBlock({
          internal_key,
          parity: output.parity,
          path: [ref.tapLeafHash(sibling)],
        }),
        script,
      },
    };
  };

  // The ways an aggregate key is involved in a taproot output
  const kinds = {
    // BIP 373: the aggregate key is the taproot output key
    'output key': () => ({
      aggregate_key: aggregate,
      script: `5120${xOnlyOf(aggregate)}`,
      signing_key: xOnlyOf(aggregate),
      tweaks: [],
    }),

    // BIP 373: the taproot output key is derived from the aggregate key
    'derived output key': () => {
      const child = derived([0, 3]);

      return {
        aggregate_key: child.key,
        derivation: {path: 'm/0/3', public_key: child.key},
        script: `5120${xOnlyOf(child.key)}`,
        signing_key: xOnlyOf(child.key),
        tweaks: plain(child.tweaks),
      };
    },

    // BIP 373: the aggregate key is the internal key, without a script tree
    'internal key': () => {
      const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});

      return {
        aggregate_key: flows.compressedOutputKey(output),
        script: output.script,
        signing_key: output.output_key,
        tweaks: [{is_xonly: true, tweak: output.tweak}],
      };
    },

    // BIP 373: the aggregate key is the internal key of a script tree
    'internal key with a script tree': () => {
      const tree = treeOf({
        internal_key: xOnlyOf(aggregate),
        key: other.public_key,
      });

      return {
        aggregate_key: flows.compressedOutputKey(tree.output),
        script: tree.output.script,
        signing_key: tree.output.output_key,
        taproot_input: {
          internal_key: xOnlyOf(aggregate),
          leaf_scripts: [tree.leaf],
        },
        tweaks: [{is_xonly: true, tweak: tree.output.tweak}],
      };
    },

    // BIP 373: the internal key is derived from the aggregate key
    'derived internal key': () => {
      const child = derived([1, 2]);
      const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});

      return {
        aggregate_key: flows.compressedOutputKey(output),
        derivation: {path: 'm/1/2', public_key: child.key},
        script: output.script,
        signing_key: output.output_key,
        tweaks: [
          ...plain(child.tweaks),
          {is_xonly: true, tweak: output.tweak},
        ],
      };
    },

    // BIP 373: the aggregate key is a key in a leaf script
    'leaf key': () => {
      const tree = treeOf({
        internal_key: xOnlyOf(other.public_key),
        key: aggregate,
      });

      return {
        aggregate_key: aggregate,
        leaf: tree.leaf,
        leaf_hash: tree.hash,
        script: tree.output.script,
        signing_key: xOnlyOf(aggregate),
        taproot_input: {leaf_scripts: [tree.leaf]},
        tweaks: [],
      };
    },

    // BIP 373: a key in a leaf script is derived from the aggregate key
    'derived leaf key': () => {
      const child = derived([7]);

      const tree = treeOf({
        internal_key: xOnlyOf(other.public_key),
        key: child.key,
      });

      return {
        aggregate_key: child.key,
        derivation: {path: 'm/7', public_key: child.key},
        leaf: tree.leaf,
        leaf_hash: tree.hash,
        script: tree.output.script,
        signing_key: xOnlyOf(child.key),
        taproot_input: {leaf_scripts: [tree.leaf]},
        tweaks: plain(child.tweaks),
      };
    },
  };

  // A PSBT spending a MuSig2 output, updated with what signers need
  const scenario = (kind, args = {}) => {
    const spend = kinds[kind]();
    const spends = [{value, script: spend.script}];

    const funded = flows.fundedPsbt({outputs: args.outputs, spends});

    const update = {
      psbt: funded.psbt,
      musig2_participants: [{participant_keys: pks}],
    };

    if (!!spend.derivation) {
      update.bip32_derivations = [{
        fingerprint: ref.fingerprint(aggregate),
        ...spend.derivation,
      }];
    }

    if (!!spend.taproot_input) {
      update.taproot_inputs = [{...spend.taproot_input, vin: 0}];
    }

    if (args.sighash !== undefined) {
      const tx = decodePsbt({psbt: funded.psbt}).unsigned_transaction;
      const [input] = ref.parseTx(tx).inputs;

      update.sighashes = [{id: input.id, sighash: args.sighash, vout: 0}];
    }

    const {psbt} = updatePsbt(update);

    return {...spend, psbt, prevouts: funded.prevouts};
  };

  return {aggregate, derived, keys, other, pks, scenario};
};

// The BIP 341 message that a scenario signs for its input
const messageOf = ({hash_type, leaf_hash, prevouts, psbt}) => ref.sigHash({
  leaf_hash,
  prevouts,
  hash_type: hash_type || 0,
  transaction: decodePsbt({psbt}).unsigned_transaction,
  vin: 0,
});

// The default participants have an aggregate key with an even y
module.exports = {
  ...setOf([11, 12, 13]),
  messageOf,
  setOf,
  value,
  xOnlyOf,
  kinds: [
    'output key',
    'derived output key',
    'internal key',
    'internal key with a script tree',
    'derived internal key',
    'leaf key',
    'derived leaf key',
  ],
};
