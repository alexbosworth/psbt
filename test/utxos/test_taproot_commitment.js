const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {taprootCommitment} = require('./../../utxos');

// Test scenarios
const tests = {
  a_key_and_a_script_tree_commit_to_an_output_key: {
    args: {
      internal_key: '531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337',
      merkle_root: 'edb35ea3995f7dabbc96323f5e7fe7251ed003e41d2fc9ed9b6089a6ac8fce67',
    },
    msg: 'An internal key and a script tree root commit to an output key',
    result: {
      output_key: 'ea24603715a2a1a8f443fa78013786377bb6f58b2f5b3761af4fc688236979f7',
      parity: 0,
    },
  },
  a_key_without_a_script_tree_commits_to_an_output_key: {
    args: {internal_key: '1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f'},
    msg: 'An internal key without a script tree commits to an output key',
    result: {
      output_key: '8c5db7f797196d6edc4dd7df6048f4ea6b883a6af6af032342088f436543790f',
      parity: 1,
    },
  },
  a_key_that_is_not_a_point_has_no_output_key: {
    args: {internal_key: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'},
    msg: 'An internal key that is not on the curve has no output key',
    result: {},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    strictSame(taprootCommitment(args), result, 'Got expected output key');

    return;
  });
});
