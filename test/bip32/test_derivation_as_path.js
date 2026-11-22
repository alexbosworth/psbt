const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const derivationAsPath = require('./../../bip32/derivation_as_path');

// Test scenarios
const tests = {
  hardened_and_normal_path_elements_are_decoded: {
    args: {
      derivation: Buffer.from('d90c6a4f0000008001000000', 'hex'),
    },
    msg: 'Hardened and normal path elements are decoded',
    result: {
      path: "m/0'/1",
    },
  },
  a_derivation_shorter_than_a_fingerprint_is_rejected: {
    args: {
      derivation: Buffer.from('aabb', 'hex'),
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A derivation shorter than a fingerprint is rejected',
  },
  a_fingerprint_without_path_elements_has_no_path: {
    args: {
      derivation: Buffer.from('d90c6a4f', 'hex'),
    },
    msg: 'A fingerprint without path elements has no path',
    result: {},
  },
  a_derivation_with_a_partial_path_element_is_rejected: {
    args: {
      derivation: Buffer.from('d90c6a4f5600', 'hex'),
    },
    err: 'ExpectedCompletePathElementsInBip32Derivation',
    msg: 'A derivation with a partial path element is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => derivationAsPath(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(derivationAsPath(args), result, 'Got expected result');

    return;
  });
});
