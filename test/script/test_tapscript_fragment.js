const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const tapscriptFragment = require('./../../script/tapscript_fragment');

// Test scenarios
const tests = {
  keys_added_with_op_checksigadd_are_a_k_of_n_fragment: {
    args: {
      start: 0,
      tokens: [
        {
          data: Buffer.from('5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56', 'hex'),
          opcode: 32,
          raw: Buffer.from('205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56', 'hex'),
        },
        {
          data: undefined,
          opcode: 172,
          raw: Buffer.from('ac', 'hex'),
        },
        {
          data: Buffer.from('80164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1', 'hex'),
          opcode: 32,
          raw: Buffer.from('2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1', 'hex'),
        },
        {
          data: undefined,
          opcode: 186,
          raw: Buffer.from('ba', 'hex'),
        },
        {
          data: Buffer.from('e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926', 'hex'),
          opcode: 32,
          raw: Buffer.from('20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926', 'hex'),
        },
        {
          data: undefined,
          opcode: 186,
          raw: Buffer.from('ba', 'hex'),
        },
        {
          data: undefined,
          opcode: 82,
          raw: Buffer.from('52', 'hex'),
        },
        {
          data: undefined,
          opcode: 156,
          raw: Buffer.from('9c', 'hex'),
        },
      ],
    },
    msg: 'Keys added with OP_CHECKSIGADD are a k of n fragment',
    result: {
      fragment: {
        keys: [
          '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
          '80164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1',
          'e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926',
        ],
        required: 2,
      },
      is_verify: false,
      next: 8,
    },
  },
  a_ripemd160_hashlock_with_op_equalverify_is_a_verify_fragment: {
    args: {
      start: 0,
      tokens: [
        {
          data: undefined,
          opcode: 130,
          raw: Buffer.from('82', 'hex'),
        },
        {
          data: Buffer.from('20', 'hex'),
          opcode: 1,
          raw: Buffer.from('0120', 'hex'),
        },
        {
          data: undefined,
          opcode: 136,
          raw: Buffer.from('88', 'hex'),
        },
        {
          data: undefined,
          opcode: 166,
          raw: Buffer.from('a6', 'hex'),
        },
        {
          data: Buffer.from('0101010101010101010101010101010101010101', 'hex'),
          opcode: 20,
          raw: Buffer.from('140101010101010101010101010101010101010101', 'hex'),
        },
        {
          data: undefined,
          opcode: 136,
          raw: Buffer.from('88', 'hex'),
        },
        {
          data: Buffer.from('1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
          opcode: 32,
          raw: Buffer.from('201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
        },
        {
          data: undefined,
          opcode: 172,
          raw: Buffer.from('ac', 'hex'),
        },
      ],
    },
    msg: 'A ripemd160 hashlock with OP_EQUALVERIFY is a verify fragment',
    result: {
      fragment: {
        hash: '0101010101010101010101010101010101010101',
        hash_function: 'ripemd160',
      },
      is_verify: true,
      next: 6,
    },
  },
  an_absolute_timelock_is_the_last_fragment: {
    args: {
      start: 3,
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
    msg: 'An absolute timelock is the last fragment',
    result: {
      fragment: {
        after: 5,
      },
      is_verify: false,
      next: 5,
    },
  },
  a_key_checked_alone_with_op_checksig_is_the_last_fragment: {
    args: {
      start: 0,
      tokens: [
        {
          data: Buffer.from('8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8', 'hex'),
          opcode: 32,
          raw: Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8', 'hex'),
        },
        {
          data: undefined,
          opcode: 172,
          raw: Buffer.from('ac', 'hex'),
        },
      ],
    },
    msg: 'A key checked alone with OP_CHECKSIG is the last fragment',
    result: {
      fragment: {
        keys: [
          '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
        ],
        required: 1,
      },
      is_verify: false,
      next: 2,
    },
  },
  a_relative_timelock_with_op_verify_is_a_verify_fragment: {
    args: {
      start: 0,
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
    msg: 'A relative timelock with OP_VERIFY is a verify fragment',
    result: {
      fragment: {
        older: 144,
      },
      is_verify: true,
      next: 3,
    },
  },
  a_token_that_starts_no_fragment_has_no_fragment: {
    args: {
      start: 2,
      tokens: [
        {
          data: Buffer.from('8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8', 'hex'),
          opcode: 32,
          raw: Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8', 'hex'),
        },
        {
          data: undefined,
          opcode: 173,
          raw: Buffer.from('ad', 'hex'),
        },
        {
          data: undefined,
          opcode: 81,
          raw: Buffer.from('51', 'hex'),
        },
      ],
    },
    msg: 'A token that starts no fragment has no fragment',
    result: {},
  },
  a_key_checked_with_op_checksigverify_is_a_verify_fragment: {
    args: {
      start: 0,
      tokens: [
        {
          data: Buffer.from('1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
          opcode: 32,
          raw: Buffer.from('201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
        },
        {
          data: undefined,
          opcode: 173,
          raw: Buffer.from('ad', 'hex'),
        },
      ],
    },
    msg: 'A key checked with OP_CHECKSIGVERIFY is a verify fragment',
    result: {
      fragment: {
        keys: [
          '1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f',
        ],
        required: 1,
      },
      is_verify: true,
      next: 2,
    },
  },
  a_key_checked_with_op_checksig_before_other_tokens_has_no_fragment: {
    args: {
      start: 0,
      tokens: [
        {
          data: Buffer.from('1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
          opcode: 32,
          raw: Buffer.from('201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
        },
        {
          data: undefined,
          opcode: 172,
          raw: Buffer.from('ac', 'hex'),
        },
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
          opcode: 117,
          raw: Buffer.from('75', 'hex'),
        },
      ],
    },
    msg: 'A key checked with OP_CHECKSIG before other tokens has no fragment',
    result: {},
  },
  keys_without_a_required_count_have_no_fragment: {
    args: {
      start: 0,
      tokens: [
        {
          data: Buffer.from('1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
          opcode: 32,
          raw: Buffer.from('201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
        },
        {
          data: undefined,
          opcode: 172,
          raw: Buffer.from('ac', 'hex'),
        },
        {
          data: Buffer.from('4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766', 'hex'),
          opcode: 32,
          raw: Buffer.from('204d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766', 'hex'),
        },
        {
          data: undefined,
          opcode: 186,
          raw: Buffer.from('ba', 'hex'),
        },
        {
          data: undefined,
          opcode: 83,
          raw: Buffer.from('53', 'hex'),
        },
        {
          data: undefined,
          opcode: 156,
          raw: Buffer.from('9c', 'hex'),
        },
      ],
    },
    msg: 'Keys without a required count have no fragment',
    result: {},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(tapscriptFragment(args), result, 'Got expected result');

    return;
  });
});
