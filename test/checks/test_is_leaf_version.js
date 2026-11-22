const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const isLeafVersion = require('./../../checks/is_leaf_version');

// Test scenarios
const tests = {
  a_version_with_the_parity_bit_set_is_not_a_leaf_version: {
    args: {
      version: 80,
    },
    msg: 'A version with the parity bit set is not a leaf version',
    result: false,
  },
  an_odd_version_is_not_a_leaf_version: {
    args: {
      version: 193,
    },
    msg: 'An odd version is not a leaf version',
    result: false,
  },
  the_tapscript_version_is_a_leaf_version: {
    args: {
      version: 192,
    },
    msg: 'The tapscript version is a leaf version',
    result: true,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(isLeafVersion(args), result, 'Got expected result');

    return;
  });
});
