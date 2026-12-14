const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const {sortKeys} = require('./../../musig2');
const vectors = require('./../fixtures/bip327_key_sort_vectors');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');

// Test scenarios
const tests = {
  bip327_key_sort_vector: {
    args: {public_keys: vectors.pubkeys.map(hexAsBuffer)},
    msg: 'BIP 327 key sort test vector sorts public keys',
    result: {sorted: vectors.sorted_pubkeys.map(hexAsBuffer)},
  },
  keys_are_not_changed_by_sorting: {
    args: {public_keys: []},
    msg: 'No keys sort to no keys',
    result: {sorted: []},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const original = args.public_keys.slice();

    deepEqual(sortKeys(args), result, 'Got expected sorted keys');

    // The given list of keys is left in its original order
    deepEqual(args.public_keys, original, 'Original order is kept');

    return;
  });
});
