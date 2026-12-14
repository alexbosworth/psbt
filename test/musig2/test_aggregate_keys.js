const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {aggregateKeys} = require('./../../musig2');
const keyAggVectors = require('./../fixtures/bip327_key_agg_vectors');
const keySortVectors = require('./../fixtures/bip327_key_sort_vectors');
const {sortKeys} = require('./../../musig2');
const xpubVectors = require('./../fixtures/bip328_vectors');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keys = keyAggVectors.pubkeys.map(hexAsBuffer);
const tweaks = keyAggVectors.tweaks.map(hexAsBuffer);

// The BIP 327 errors map to errors and the signer at fault
const errors = {
  'The result of tweaking cannot be infinity.':
    'UnexpectedInfinityForMusig2TweakedKey',
  'The tweak must be less than n.': 'ExpectedMusig2TweakLessThanCurveOrder',
  pubkey: 'ExpectedValidMusig2PublicKey',
};

// Test scenarios
const tests = [
  ...keyAggVectors.valid_test_cases.map((n, i) => ({
    args: {public_keys: n.key_indices.map(i => keys[i]), tweaks: []},
    msg: `BIP 327 key aggregation valid test vector ${i}`,
    result: {x_only: n.expected.toLowerCase()},
  })),
  ...keyAggVectors.error_test_cases.map((n, i) => ({
    args: {
      public_keys: n.key_indices.map(i => keys[i]),
      tweaks: n.tweak_indices.map((index, j) => ({
        is_xonly: n.is_xonly[j],
        tweak: tweaks[index],
      })),
    },
    err: errors[n.error.message || n.error.contrib],
    msg: `BIP 327 key aggregation error test vector ${i}: ${n.comment}`,
    signer: n.error.signer,
  })),
  ...xpubVectors.map((n, i) => ({
    args: {public_keys: n.keys.map(hexAsBuffer), tweaks: []},
    msg: `BIP 328 aggregate public key test vector ${i}`,
    result: {point: n.aggregate_pubkey},
  })),
  {
    args: {
      public_keys: sortKeys({
        public_keys: keySortVectors.pubkeys.map(hexAsBuffer),
      }).sorted,
      tweaks: [],
    },
    msg: 'Sorted keys aggregate the same whatever order they were given in',
    result: {
      point: bufferAsHex(aggregateKeys({
        public_keys: keySortVectors.sorted_pubkeys.map(hexAsBuffer),
        tweaks: [],
      }).point),
    },
  },
  {
    args: {public_keys: [], tweaks: []},
    err: 'ExpectedMusig2PublicKeys',
    msg: 'At least one public key is needed to aggregate keys',
  },
  {
    args: {public_keys: [keys[0].subarray(1)], tweaks: []},
    err: 'ExpectedValidMusig2PublicKey',
    msg: 'An x only public key is not a valid MuSig2 public key',
    signer: 0,
  },
  {
    args: {public_keys: [keys[0], 'key'], tweaks: []},
    err: 'ExpectedValidMusig2PublicKey',
    msg: 'A public key has to be a buffer',
    signer: 1,
  },
  {
    args: {
      public_keys: [keys[0]],
      tweaks: [{is_xonly: true, tweak: tweaks[1].subarray(1)}],
    },
    err: 'ExpectedMusig2TweakOf32Bytes',
    msg: 'A tweak has to be 32 bytes',
  },
  {
    args: {
      public_keys: [keys[0], keys[1]],
      tweaks: [{is_xonly: false, tweak: Buffer.alloc(32)}],
    },
    msg: 'A zero tweak leaves the aggregate key as it is',
    result: {
      point: bufferAsHex(aggregateKeys({
        public_keys: [keys[0], keys[1]],
        tweaks: [],
      }).point),
    },
  },
];

// Run the tests
tests.forEach(({args, err, msg, result, signer}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => aggregateKeys(args), error => {
        equal(error.message, err, 'Got expected error');

        // The error names the signer that gave an invalid public key
        if (signer !== undefined) {
          equal(error.cause.signer, signer, 'Got expected signer at fault');
        }

        return true;
      });

      return;
    }

    const {point} = aggregateKeys(args);

    if (!!result.x_only) {
      equal(bufferAsHex(point.subarray(1)), result.x_only, 'Got x only key');
    }

    if (!!result.point) {
      equal(bufferAsHex(point), result.point.toLowerCase(), 'Got full key');
    }

    return;
  });
});
