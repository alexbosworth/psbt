const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const preimageHash = require('./../../spends/preimage_hash');

// Test scenarios
const tests = {
  a_preimage_is_hashed_with_the_hash_function_of_its_type: {
    args: {
      preimage: Buffer.from('01', 'hex'),
      type: '0a',
    },
    msg: 'A preimage is hashed with the hash function of its type',
    result: {
      hash: Buffer.from('f291ba5015df348c80853fa5bb0f7946f5c9e1b3', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(preimageHash(args), result, 'Got expected result');

    return;
  });
});
