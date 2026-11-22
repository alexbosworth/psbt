const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const serializeOutpoint = require('./../../sighash/serialize_outpoint');

// Test scenarios
const tests = {
  an_outpoint_is_serialized_with_its_reversed_id: {
    args: {
      id: '265f2c91c257199050d9f0fb602e41fbd526b088ac6a313b5d4c6db6d6c2825b',
      script: '',
      sequence: 0,
      vout: 0,
    },
    msg: 'An outpoint is serialized with its reversed id',
    result: Buffer.from('5b82c2d6b66d4c5d3b316aac88b026d5fb412e60fbf0d950901957c2912c5f2600000000', 'hex'),
  },
  the_output_index_follows_the_reversed_id: {
    args: {
      id: '0000000000000000000000000000000000000000000000000000000000000001',
      vout: 2,
    },
    msg: 'The output index follows the reversed id',
    result: Buffer.from('010000000000000000000000000000000000000000000000000000000000000002000000', 'hex'),
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(serializeOutpoint(args), result, 'Got expected result');

    return;
  });
});
