const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {parseWitnessElements} = require('./../../transactions');

// Test scenarios
const tests = {
  an_empty_element_is_parsed: {
    args: {
      encoded: Buffer.from('00', 'hex'),
    },
    msg: 'An empty element is parsed',
    result: {
      elements: [
        Buffer.from('', 'hex'),
      ],
    },
  },
  an_element_shorter_than_its_stated_length_is_rejected: {
    args: {
      encoded: Buffer.from('05aabb', 'hex'),
    },
    err: 'ExpectedFullWitnessElement',
    msg: 'An element shorter than its stated length is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => parseWitnessElements(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(parseWitnessElements(args), result, 'Got expected result');

    return;
  });
});
