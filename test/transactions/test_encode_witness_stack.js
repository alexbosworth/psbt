const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const {encodeWitnessStack} = require('./../../transactions');

// Test scenarios
const tests = {
  a_witness_stack_is_encoded_with_its_element_count_and_lengths: {
    args: {
      elements: [
        Buffer.from('c0194ed8b174bb8146fb90ac2468bb368f75c37b835add25546dbc24784102edfb3354f4ed98d7416d9b38328d32b8bb840098a6a7879e76a14e1c5c61b577f0', 'hex'),
      ],
    },
    msg: 'A witness stack is encoded with its element count and lengths',
    result: {
      witness: Buffer.from('0140c0194ed8b174bb8146fb90ac2468bb368f75c37b835add25546dbc24784102edfb3354f4ed98d7416d9b38328d32b8bb840098a6a7879e76a14e1c5c61b577f0', 'hex'),
    },
  },
  an_empty_element_is_encoded_with_a_zero_length: {
    args: {
      elements: [
        Buffer.from('', 'hex'),
        Buffer.from('ab', 'hex'),
      ],
    },
    msg: 'An empty element is encoded with a zero length',
    result: {
      witness: Buffer.from('020001ab', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(encodeWitnessStack(args), result, 'Got expected result');

    return;
  });
});
