const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {taprootLeafHash} = require('./../../utxos');

// Test scenarios
const tests = {
  a_tapscript_leaf_is_hashed_with_its_version: {
    args: {script: '204d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac', version: 192},
    msg: 'A tapscript leaf is hashed with its leaf version',
    result: {hash: 'f187614054c95f166583937b7f5fd07edfdc4b304234612600954adb5f2de5b5'},
  },
  a_leaf_of_another_version_has_another_hash: {
    args: {script: '51', version: 194},
    msg: 'A leaf of a future leaf version is hashed with that version',
    result: {hash: '7f2e1235044710205aaec280e6d3075ca84a1b2f239bdcb3fe1db04234142f90'},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    strictSame(taprootLeafHash(args), result, 'Got expected leaf hash');

    return;
  });
});
