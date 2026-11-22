const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const isWitnessProgram = require('./../../utxos/is_witness_program');

// Test scenarios
const tests = {
  a_program_that_is_not_pushed_directly_is_not_a_witness_program: {
    args: {
      script: Buffer.from('0001ab', 'hex'),
    },
    msg: 'A program that is not pushed directly is not a witness program',
    result: false,
  },
  a_version_1_push_of_two_bytes_is_a_witness_program: {
    args: {
      script: Buffer.from('51024e73', 'hex'),
    },
    msg: 'A version 1 push of two bytes is a witness program',
    result: true,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(isWitnessProgram(args), result, 'Got expected result');

    return;
  });
});
