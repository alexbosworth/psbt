const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const {aggregateKeys} = require('./../../musig2');
const {decodePsbt} = require('./../../');
const {musig2Spends} = require('./../../spends');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const inputOf = n => decodePsbt({psbt: vectors.valid[n].psbt}).inputs[0];
const keys = vectors.participants.map(n => n.public_key.toLowerCase());
const outputKeyOf = input => input.witness_utxo.script_pub.slice(4);

// Sessions are compared with their tweaks as hex
const asHex = sessions => sessions.map(n => ({
  ...n,
  tweaks: n.tweaks.map(({is_xonly, tweak}) => {
    return {is_xonly, tweak: bufferAsHex(tweak)};
  }),
}));

const outputKeySpend = inputOf(0);
const internalKeySpend = inputOf(3);
const leafSpend = inputOf(6);
const derivedKeySpend = inputOf(9);

// The aggregate key of participants in another order
const reordered = [keys[1], keys[0], keys[2]];

const reorderedKey = bufferAsHex(aggregateKeys({
  public_keys: reordered.map(hexAsBuffer),
  tweaks: [],
}).point);

// The internal key is derived from the aggregate key along this path
const [derivedOrigin] = derivedKeySpend.bip32_derivations.filter(n => {
  return !!n.path;
});

// Test scenarios
const tests = [
  {
    args: {input: outputKeySpend, output_key: outputKeyOf(outputKeySpend)},
    msg: 'An aggregate key that is the output key signs as it is',
    result: {
      sessions: [{
        aggregate_key: vectors.aggregate_key,
        is_internal_key: false,
        leaf_hash: undefined,
        participant_keys: keys,
        public_key: vectors.aggregate_key.slice(2),
        tweaks: [],
      }],
    },
  },
  {
    args: {input: internalKeySpend, output_key: outputKeyOf(internalKeySpend)},
    msg: 'An aggregate key that is the internal key is tweaked',
    result: {
      sessions: [{
        aggregate_key: '032967d2d020a9795da72b51be4f3fca25bb0e57e91c5b3e7a81abfa7232a34942',
        is_internal_key: true,
        leaf_hash: undefined,
        participant_keys: keys,
        public_key: '2967d2d020a9795da72b51be4f3fca25bb0e57e91c5b3e7a81abfa7232a34942',
        tweaks: [{
          is_xonly: true,
          tweak: '933428366584f806d8d7f8a4098da748d696b2257465f15d577616b032d39db4',
        }],
      }],
    },
  },
  {
    args: {input: leafSpend, output_key: outputKeyOf(leafSpend)},
    msg: 'An aggregate key that a leaf checks signs the leaf',
    result: {
      sessions: [{
        aggregate_key: vectors.aggregate_key,
        is_internal_key: false,
        leaf_hash: 'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c',
        participant_keys: keys,
        public_key: vectors.aggregate_key.slice(2),
        tweaks: [],
      }],
    },
  },
  {
    args: {input: derivedKeySpend, output_key: outputKeyOf(derivedKeySpend)},
    msg: 'A key derived from an aggregate key has derivation tweaks',
    result: {
      sessions: [{
        aggregate_key: '02d0b226c6599f273874df8fe684ab6c3028081bee8a2cbed31a136f5865f6cfa4',
        is_internal_key: true,
        leaf_hash: undefined,
        participant_keys: keys,
        public_key: 'd0b226c6599f273874df8fe684ab6c3028081bee8a2cbed31a136f5865f6cfa4',
        tweaks: [
          {
            is_xonly: false,
            tweak: '540ce31f7dd35cd71ad1bc67a7e9e89ebabaf317d1bdbecb630630a645a7d082',
          },
          {
            is_xonly: false,
            tweak: '7ed55cb376e49b2ec1c8dff457734453ab2c376278f7b2836b8b7894e5b80fef',
          },
          {
            is_xonly: true,
            tweak: '60430e6cea034de5bb2d911ed9f57469c01214c3141c693a297d573cab45af7c',
          },
        ],
      }],
    },
  },
  {
    args: {
      input: {
        bip32_derivations: [{
          ...derivedOrigin,
          path: 'm',
          public_key: vectors.aggregate_key.slice(2),
        }],
        musig2_participants: outputKeySpend.musig2_participants,
      },
      output_key: outputKeyOf(outputKeySpend),
    },
    msg: 'A key that is found two ways has one session',
    result: {
      sessions: [{
        aggregate_key: vectors.aggregate_key,
        is_internal_key: false,
        leaf_hash: undefined,
        participant_keys: keys,
        public_key: vectors.aggregate_key.slice(2),
        tweaks: [],
      }],
    },
  },
  {
    args: {input: {}, output_key: outputKeyOf(outputKeySpend)},
    msg: 'An input without MuSig2 participants has no sessions',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        musig2_participants: [{
          aggregate_key: vectors.aggregate_key,
          participant_keys: [],
        }],
      },
      output_key: outputKeyOf(outputKeySpend),
    },
    msg: 'An aggregate key without participants has no sessions',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        musig2_participants: [{
          aggregate_key: bufferAsHex(aggregateKeys({
            public_keys: [keys[0], keys[0], keys[1]].map(hexAsBuffer),
            tweaks: [],
          }).point),
          participant_keys: [keys[0], keys[0], keys[1]],
        }],
      },
      output_key: bufferAsHex(aggregateKeys({
        public_keys: [keys[0], keys[0], keys[1]].map(hexAsBuffer),
        tweaks: [],
      }).point).slice(2),
    },
    msg: 'A participant that is given twice cannot sign',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        musig2_participants: [{
          aggregate_key: vectors.aggregate_key,
          participant_keys: reordered,
        }],
      },
      output_key: outputKeyOf(outputKeySpend),
    },
    msg: 'Participants that do not aggregate to their key cannot sign',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        musig2_participants: [{
          aggregate_key: reorderedKey,
          participant_keys: reordered,
        }],
      },
      output_key: outputKeyOf(outputKeySpend),
    },
    msg: 'An aggregate key that the input does not use has no sessions',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        ...internalKeySpend,
        taproot_root_hash: '01'.repeat(32),
      },
      output_key: outputKeyOf(internalKeySpend),
    },
    msg: 'An internal key that does not tweak to the output key cannot sign',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        ...derivedKeySpend,
        bip32_derivations: [{...derivedOrigin, path: 'm/1/3'}],
      },
      output_key: outputKeyOf(derivedKeySpend),
    },
    msg: 'A key origin path that does not derive its key is ignored',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        ...derivedKeySpend,
        bip32_derivations: [{...derivedOrigin, path: `m/1'/2`}],
      },
      output_key: outputKeyOf(derivedKeySpend),
    },
    msg: 'A hardened key origin path is ignored',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        ...derivedKeySpend,
        bip32_derivations: [{...derivedOrigin, fingerprint: '00000000'}],
      },
      output_key: outputKeyOf(derivedKeySpend),
    },
    msg: 'A key origin of another fingerprint is not derived',
    result: {sessions: []},
  },
];

// Run the tests
tests.forEach(({args, msg, result}) => {
  return test(msg, () => {
    const {sessions} = musig2Spends(args);

    deepEqual(asHex(sessions), result.sessions, 'Got expected sessions');

    return;
  });
});
