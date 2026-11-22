const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {taprootLeafCommitment} = require('./../../utxos');

// Test scenarios
const tests = {
  a_control_block_commits_a_leaf_to_a_tree: {
    args: {
      control_block: 'c0531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337f187614054c95f166583937b7f5fd07edfdc4b304234612600954adb5f2de5b57f2e1235044710205aaec280e6d3075ca84a1b2f239bdcb3fe1db04234142f90',
      script: '204d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac201b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fba529c',
    },
    msg: 'A control block commits a leaf script to a key and a tree root',
    result: {
      internal_key: '531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337',
      leaf_hash: '7a0c360ff3e4a6b2e99c51f0d76c0cb814d344599071875ed4ada2d60d96ab9e',
      merkle_root: 'edb35ea3995f7dabbc96323f5e7fe7251ed003e41d2fc9ed9b6089a6ac8fce67',
      parity: 0,
      version: 192,
    },
  },
  a_control_block_of_a_shallow_leaf_has_a_shorter_path: {
    args: {
      control_block: 'c2531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe33743429eaa41c697f290f691d79627e3c35190b0ce60ed8fbaf18a084dabc2c30f',
      script: '51',
    },
    msg: 'A leaf closer to the root has a shorter path to the same root',
    result: {
      internal_key: '531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337',
      leaf_hash: '7f2e1235044710205aaec280e6d3075ca84a1b2f239bdcb3fe1db04234142f90',
      merkle_root: 'edb35ea3995f7dabbc96323f5e7fe7251ed003e41d2fc9ed9b6089a6ac8fce67',
      parity: 0,
      version: 194,
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    strictSame(taprootLeafCommitment(args), result, 'Got expected commitment');

    return;
  });
});
