const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const hash160 = require('./../../spends/hash160');

// Test scenarios
const tests = {
  empty_data_is_hashed_with_sha256_and_ripemd160: {
    args: {
      data: Buffer.from('', 'hex'),
    },
    msg: 'Empty data is hashed with sha256 and ripemd160',
    result: Buffer.from('b472a266d0bd89c13706a4132ccfb16f7c3b9fcb', 'hex'),
  },
  a_public_key_is_hashed_to_its_key_hash: {
    args: {
      data: Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    msg: 'A public key is hashed to its key hash',
    result: Buffer.from('751e76e8199196d454941c45d1b3a323f1433bd6', 'hex'),
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(hash160(args), result, 'Got expected result');

    return;
  });
});
