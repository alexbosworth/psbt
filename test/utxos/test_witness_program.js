const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const witnessProgram = require('./../../utxos/witness_program');

// Test scenarios
const tests = {
  a_version_1_program_is_read: {
    args: {
      script: Buffer.from('510111', 'hex'),
    },
    msg: 'A version 1 program is read',
    result: {
      program: Buffer.from('11', 'hex'),
      version: 1,
    },
  },
  an_empty_script_is_not_a_witness_program: {
    args: {
      script: Buffer.from('', 'hex'),
    },
    msg: 'An empty script is not a witness program',
    result: {},
  },
  a_script_without_a_program_is_not_a_witness_program: {
    args: {
      script: Buffer.from('51', 'hex'),
    },
    msg: 'A script without a program is not a witness program',
    result: {},
  },
  a_version_0_program_is_read: {
    args: {
      script: Buffer.from('0001ab', 'hex'),
    },
    msg: 'A version 0 program is read',
    result: {
      program: Buffer.from('ab', 'hex'),
      version: 0,
    },
  },
  a_program_pushed_with_op_pushdata1_is_not_a_witness_program: {
    args: {
      script: Buffer.from('004c141111111111111111111111111111111111111111', 'hex'),
    },
    msg: 'A program pushed with OP_PUSHDATA1 is not a witness program',
    result: {},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(witnessProgram(args), result, 'Got expected result');

    return;
  });
});
