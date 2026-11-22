const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const serializeOutput = require('./../../sighash/serialize_output');

// Test scenarios
const tests = {
  an_output_is_serialized_with_its_tokens_and_script: {
    args: {
      script: '6a01aa',
      tokens: 0,
    },
    msg: 'An output is serialized with its tokens and script',
    result: Buffer.from('0000000000000000036a01aa', 'hex'),
  },
  tokens_are_eight_little_endian_bytes_before_the_script: {
    args: {
      script: '51',
      tokens: 1000,
    },
    msg: 'Tokens are eight little endian bytes before the script',
    result: Buffer.from('e8030000000000000151', 'hex'),
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(serializeOutput(args), result, 'Got expected result');

    return;
  });
});
