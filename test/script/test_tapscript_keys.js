const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {tapscriptKeys} = require('./../../script');

const bufferAsHex = buffer => buffer.toString('hex');

// Test scenarios
const tests = {
  keys_checked_by_checksig_and_checksigadd_are_found: {
    args: {script: '204d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fba529c'},
    msg: 'Keys before OP_CHECKSIG and OP_CHECKSIGADD are checked keys',
    result: ['4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766', '1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f'],
  },
  a_key_checked_by_checksigverify_is_found: {
    args: {script: '201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fad51'},
    msg: 'A key before OP_CHECKSIGVERIFY is a checked key',
    result: ['1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f'],
  },
  a_key_that_is_only_data_is_not_found: {
    args: {script: '201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f7551ac'},
    msg: 'A key that is only data is not a checked key',
    result: [],
  },
  a_compressed_key_is_not_a_tapscript_key: {
    args: {script: '21021b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fac'},
    msg: 'A compressed public key is not a key that tapscript checks',
    result: [],
  },
  a_script_that_cannot_be_parsed_has_no_keys: {
    args: {script: '4c'},
    msg: 'A script that cannot be parsed has no checked keys',
    result: [],
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const {keys} = tapscriptKeys(args);

    strictSame(keys.map(bufferAsHex), result, 'Got expected keys');

    return;
  });
});
