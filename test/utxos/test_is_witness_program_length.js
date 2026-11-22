const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const isProgramLength = require('./../../utxos/is_witness_program_length');

// Test scenarios
const tests = {
  a_one_byte_program_is_too_short: {
    args: {
      program: Buffer.from('11', 'hex'),
      version: 1,
    },
    msg: 'A one byte program is too short',
    result: false,
  },
  a_two_byte_program_is_long_enough_for_other_versions: {
    args: {
      program: Buffer.from('4e73', 'hex'),
      version: 1,
    },
    msg: 'A two byte program is long enough for other versions',
    result: true,
  },
  a_20_byte_version_0_program_has_a_valid_length: {
    args: {
      program: Buffer.from('d2d94b64ae08587eefc8eeb187c601e939f9037c', 'hex'),
      version: 0,
    },
    msg: 'A 20 byte version 0 program has a valid length',
    result: true,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    const got = isProgramLength(args);

    deepStrictEqual(got, result, 'Got expected result');

    return;
  });
});
