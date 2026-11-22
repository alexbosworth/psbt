const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const bip32Derivation = require('./../../bip32/bip32_derivation');

// Test scenarios
const tests = {
  a_derivation_shorter_than_a_fingerprint_is_rejected: {
    args: {
      derivation: Buffer.from('aabb', 'hex'),
      key: Buffer.from('029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f', 'hex'),
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A derivation shorter than a fingerprint is rejected',
  },
  a_derivation_with_only_a_fingerprint_has_no_path: {
    args: {
      derivation: Buffer.from('d90c6a4f', 'hex'),
      key: Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    msg: 'A derivation with only a fingerprint has no path',
    result: {
      fingerprint: 'd90c6a4f',
      path: undefined,
      public_key: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    },
  },
  a_derivation_with_a_fingerprint_and_path_is_decoded: {
    args: {
      derivation: Buffer.from('d90c6a4f00000080', 'hex'),
      key: Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    msg: 'A derivation with a fingerprint and path is decoded',
    result: {
      fingerprint: 'd90c6a4f',
      path: "m/0'",
      public_key: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => bip32Derivation(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(bip32Derivation(args), result, 'Got expected result');

    return;
  });
});
