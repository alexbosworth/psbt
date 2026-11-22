const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const transactionId = require('./../../transactions/transaction_id');

// Test scenarios
const tests = {
  a_transaction_id_is_the_reversed_hash_of_the_transaction: {
    args: {
      inputs: [
        {
          id: '3434343434343434343434343434343434343434343434343434343434343434',
          script: '',
          sequence: 4294967295,
          vout: 0,
          witness: undefined,
        },
      ],
      locktime: 0,
      outputs: [
        {
          script: '51',
          tokens: 1000,
        },
      ],
      version: 2,
    },
    msg: 'A transaction id is the reversed hash of the transaction',
    result: {
      id: 'adaf52f49b3a1d75511205c34274af1127a53a88bcb87d8ee55bf94c1047fdb1',
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(transactionId(args), result, 'Got expected result');

    return;
  });
});
