const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const hash256 = require('./../../sighash/hash256');

// Test scenarios
const tests = {
  empty_data_is_hashed_twice_with_sha256: {
    args: {
      data: Buffer.from('', 'hex'),
    },
    msg: 'Empty data is hashed twice with sha256',
    result: Buffer.from('5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456', 'hex'),
  },
  data_is_hashed_twice_with_sha256: {
    args: {
      data: Buffer.from('616263', 'hex'),
    },
    msg: 'Data is hashed twice with sha256',
    result: Buffer.from('4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358', 'hex'),
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(hash256(args), result, 'Got expected result');

    return;
  });
});
