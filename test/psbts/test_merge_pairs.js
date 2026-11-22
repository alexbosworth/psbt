const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const mergePairs = require('./../../psbts/merge_pairs');

// Test scenarios
const tests = {
  new_pairs_replace_pairs_with_the_same_key_and_are_put_in_order: {
    args: {
      order: [
        '00',
        '01',
        'fb',
      ],
      pairs: [
        {
          type: Buffer.from('f1aa', 'hex'),
          value: Buffer.from('11', 'hex'),
        },
        {
          type: Buffer.from('f5ee', 'hex'),
          value: Buffer.from('55', 'hex'),
        },
      ],
      section: [
        {
          type: Buffer.from('00', 'hex'),
          value: Buffer.from('0200000002a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00000000000ffffffffa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10000000000ffffffff01a086010000000000160014101010101010101010101010101010101010101000000000', 'hex'),
        },
        {
          type: Buffer.from('f1aa', 'hex'),
          value: Buffer.from('01', 'hex'),
        },
      ],
    },
    msg: 'New pairs replace pairs with the same key and are put in order',
    result: {
      section: [
        {
          type: Buffer.from('00', 'hex'),
          value: Buffer.from('0200000002a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00000000000ffffffffa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10000000000ffffffff01a086010000000000160014101010101010101010101010101010101010101000000000', 'hex'),
        },
        {
          type: Buffer.from('f1aa', 'hex'),
          value: Buffer.from('11', 'hex'),
        },
        {
          type: Buffer.from('f5ee', 'hex'),
          value: Buffer.from('55', 'hex'),
        },
      ],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(mergePairs(args), result, 'Got expected result');

    return;
  });
});
