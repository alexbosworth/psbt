const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const transactionParts = require('./../../sighash/transaction_parts');

// Test scenarios
const tests = {
  the_signed_parts_of_a_transaction_are_serialized: {
    args: {
      transaction: {
        inputs: [
          {
            id: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    msg: 'The signed parts of a transaction are serialized',
    result: {
      locktime: Buffer.from('00000000', 'hex'),
      outpoints: [
        Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000', 'hex'),
      ],
      outputs: [
        Buffer.from('0000000000000000036a01aa', 'hex'),
      ],
      sequences: [
        Buffer.from('ffffffff', 'hex'),
      ],
      version: Buffer.from('02000000', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(transactionParts(args), result, 'Got expected result');

    return;
  });
});
