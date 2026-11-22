const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const scriptTokens = require('./../../script/script_tokens');

// Test scenarios
const tests = {
  a_script_is_split_into_its_tokens: {
    args: {
      script: '029000b26955b1',
    },
    msg: 'A script is split into its tokens',
    result: {
      tokens: [
        {
          data: Buffer.from('9000', 'hex'),
          opcode: 2,
          raw: Buffer.from('029000', 'hex'),
        },
        {
          data: undefined,
          opcode: 178,
          raw: Buffer.from('b2', 'hex'),
        },
        {
          data: undefined,
          opcode: 105,
          raw: Buffer.from('69', 'hex'),
        },
        {
          data: undefined,
          opcode: 85,
          raw: Buffer.from('55', 'hex'),
        },
        {
          data: undefined,
          opcode: 177,
          raw: Buffer.from('b1', 'hex'),
        },
      ],
    },
  },
  a_push_past_the_end_of_the_script_has_no_tokens: {
    args: {
      script: '201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd07',
    },
    msg: 'A push past the end of the script has no tokens',
    result: {},
  },
  a_script_with_op_pushdata1_has_no_tokens: {
    args: {
      script: '4c201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fac',
    },
    msg: 'A script with OP_PUSHDATA1 has no tokens',
    result: {},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(scriptTokens(args), result, 'Got expected result');

    return;
  });
});
