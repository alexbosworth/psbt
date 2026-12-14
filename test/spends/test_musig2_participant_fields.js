const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const {decodePsbt} = require('./../../');
const {musig2ParticipantFields} = require('./../../spends');
const vectors = require('./../fixtures/bip373_psbts');

const inputOf = n => decodePsbt({psbt: vectors.valid[n].psbt}).inputs[0];
const keys = vectors.participants.map(n => n.public_key.toLowerCase());
const outputKeyOf = input => input.witness_utxo.script_pub.slice(4);

const aggregates = [{
  aggregate_key: vectors.aggregate_key,
  participant_keys: keys,
}];

const otherAggregate = {
  aggregate_key: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
  participant_keys: keys.slice(1),
};

const derivedSpend = inputOf(9);
const leafSpend = inputOf(6);
const leafHash = 'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c';

// The derivations of the first participant key
const derivations = new Map([[
  keys[0].slice(2),
  {fingerprint: '580b0887', public_key: keys[0].slice(2)},
]]);

const [derivedOrigin] = derivedSpend.bip32_derivations.filter(n => !!n.path);

// Test scenarios
const tests = [
  {
    args: {
      aggregates,
      derivations,
      leaves: [],
      origins: [],
      output_key: vectors.aggregate_key.slice(2),
    },
    msg: 'An aggregate key that is the output key is added',
    result: {
      origins: [{
        fingerprint: '580b0887',
        leaf_hashes: [],
        public_key: keys[0].slice(2),
      }],
      participants: aggregates,
    },
  },
  {
    args: {
      aggregates: [otherAggregate, ...aggregates],
      derivations: new Map(),
      internal_key: vectors.aggregate_key.slice(2),
      leaves: [],
      origins: [],
      output_key: '00'.repeat(32),
    },
    msg: 'An aggregate key that is the internal key is added',
    result: {origins: [], participants: aggregates},
  },
  {
    args: {
      aggregates,
      derivations,
      leaves: leafSpend.taproot_leaf_scripts,
      origins: [],
      output_key: outputKeyOf(leafSpend),
    },
    msg: 'An aggregate key that a leaf checks is added with the leaf',
    result: {
      origins: [{
        fingerprint: '580b0887',
        leaf_hashes: [leafHash],
        public_key: keys[0].slice(2),
      }],
      participants: aggregates,
    },
  },
  {
    args: {
      aggregates,
      derivations: new Map(),
      internal_key: derivedSpend.taproot_internal_key,
      leaves: [],
      origins: derivedSpend.bip32_derivations,
      output_key: outputKeyOf(derivedSpend),
    },
    msg: 'An aggregate key that a key is derived from is added',
    result: {origins: [], participants: aggregates},
  },
  {
    args: {
      aggregates,
      derivations: new Map(),
      internal_key: derivedSpend.taproot_internal_key,
      leaves: [],
      origins: [{...derivedOrigin, path: `m/1'/2`}],
      output_key: outputKeyOf(derivedSpend),
    },
    msg: 'A hardened path does not derive from an aggregate key',
    result: {origins: [], participants: []},
  },
  {
    args: {
      aggregates,
      derivations: new Map(),
      internal_key: derivedSpend.taproot_internal_key,
      leaves: [],
      origins: [{...derivedOrigin, path: 'm/2/1'}],
      output_key: outputKeyOf(derivedSpend),
    },
    msg: 'A path that derives another key does not add the aggregate key',
    result: {origins: [], participants: []},
  },
  {
    args: {
      aggregates,
      derivations,
      leaves: [],
      origins: [],
      output_key: '00'.repeat(32),
    },
    msg: 'An aggregate key that is not used is not added',
    result: {origins: [], participants: []},
  },
];

// Run the tests
tests.forEach(({args, msg, result}) => {
  return test(msg, () => {
    deepEqual(musig2ParticipantFields(args), result, 'Got expected fields');

    return;
  });
});
