const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const parseTaprootTree = require('./../../checks/parse_taproot_tree');

// Test scenarios
const tests = {
  a_tree_of_three_leaves_at_two_depths_is_parsed: {
    args: {
      encoded: '02c0015102c0015201c00153',
    },
    msg: 'A tree of three leaves at two depths is parsed',
    result: {
      tree: [
        {
          depth: 2,
          script: '51',
          version: 192,
        },
        {
          depth: 2,
          script: '52',
          version: 192,
        },
        {
          depth: 1,
          script: '53',
          version: 192,
        },
      ],
    },
  },
  an_empty_tree_is_rejected: {
    args: {
      encoded: '',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'An empty tree is rejected',
  },
  a_leaf_script_shorter_than_its_stated_length_is_rejected: {
    args: {
      encoded: '01c003aa',
    },
    err: 'ExpectedFullScriptForTaprootTreeLeaf',
    msg: 'A leaf script shorter than its stated length is rejected',
  },
  a_leaf_deeper_than_the_deepest_tree_is_rejected: {
    args: {
      encoded: '81c00151',
    },
    err: 'UnexpectedDepthForTaprootTreeLeaf',
    msg: 'A leaf deeper than the deepest tree is rejected',
  },
  two_leaves_at_the_root_are_rejected: {
    args: {
      encoded: '00c0015100c00151',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'Two leaves at the root are rejected',
  },
  a_leaf_with_an_odd_leaf_version_is_rejected: {
    args: {
      encoded: '01c1015101c00151',
    },
    err: 'InvalidLeafVersionForTaprootTreeLeaf',
    msg: 'A leaf with an odd leaf version is rejected',
  },
  leaves_past_the_end_of_a_complete_tree_are_rejected: {
    args: {
      encoded: '01c0015102c0015101c0015102c00151',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'Leaves past the end of a complete tree are rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => parseTaprootTree(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(parseTaprootTree(args), result, 'Got expected result');

    return;
  });
});
