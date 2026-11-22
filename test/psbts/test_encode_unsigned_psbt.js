const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const encodeUnsignedPsbt = require('./../../psbts/encode_unsigned_psbt');

// Test scenarios
const tests = {
  an_unsigned_transaction_is_encoded_as_a_psbt: {
    args: {
      inputs: [
        {
          id: '75ddabb27b8845f5247975c8a5ba7c6f336c4570708ebe230caf6db5217ae858',
          sequence: 4294967295,
          vout: 0,
        },
      ],
      locktime: 0,
      outputs: [
        {
          script: '',
          tokens: 0,
        },
      ],
      version: 2,
    },
    msg: 'An unsigned transaction is encoded as a PSBT',
    result: {
      psbt: '70736274ff01003c020000000158e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff0100000000000000000000000000000000',
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(encodeUnsignedPsbt(args), result, 'Got expected result');

    return;
  });
});
