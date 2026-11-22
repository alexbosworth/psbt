const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {paidLeafScripts} = require('./../../spends');

const futureControlBlock = 'c250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';
const futureOutputKey = 'af22177ac2b4859aa8784fdc8d31115b8ecfb44646ed90634c4fc709a1ef060f';
const keyA = '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8';
const keyB = '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56';
const keyC = '80164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1';
const keyD = 'e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926';
const multiControlBlock = 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7';
const multiScript = '205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529c';
const otherControlBlock = 'c050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92';
const otherOutputKey = 'ec2bdb016ad9c287656592357c4ffd7fc493a04de1edced22138d5d2e7d0f951';
const otherScript = '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad51';
const outputKey = '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d';
const singleControlBlock = 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92';
const singleScript = '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac';

// Test scenarios
const tests = {
  leaves_that_pay_to_keys_are_paid: {
    args: {
      leaf_scripts: [
        {
          control_block: singleControlBlock,
          script: singleScript,
          version: 192,
        },
        {
          control_block: multiControlBlock,
          script: multiScript,
          version: 192,
        },
      ],
      output_key: outputKey,
    },
    msg: 'Leaf scripts in the output tree that are miniscripts are paid',
    result: [
      {
        control_block: singleControlBlock,
        fragments: [{keys: [keyA], required: 1}],
        keys: [keyA],
        leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
        script: singleScript,
      },
      {
        control_block: multiControlBlock,
        fragments: [{keys: [keyB, keyC, keyD], required: 2}],
        keys: [keyB, keyC, keyD],
        leaf_hash: '15fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
        script: multiScript,
      },
    ],
  },
  a_leaf_of_another_version_is_not_paid: {
    args: {
      leaf_scripts: [
        {
          control_block: futureControlBlock,
          script: singleScript,
          version: 194,
        },
      ],
      output_key: futureOutputKey,
    },
    msg: 'A leaf script of a future leaf version is not paid',
    result: [],
  },
  a_leaf_that_does_not_pay_to_keys_is_not_paid: {
    args: {
      leaf_scripts: [
        {
          control_block: otherControlBlock,
          script: otherScript,
          version: 192,
        },
      ],
      output_key: otherOutputKey,
    },
    msg: 'A leaf script that is not a miniscript of fragments is not paid',
    result: [],
  },
  a_leaf_with_the_wrong_parity_is_not_paid: {
    args: {
      leaf_scripts: [
        {
          control_block: 'c050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          script: singleScript,
          version: 192,
        },
      ],
      output_key: outputKey,
    },
    msg: 'A leaf script whose control block has the wrong parity is not paid',
    result: [],
  },
  a_leaf_of_another_output_is_not_paid: {
    args: {
      leaf_scripts: [
        {
          control_block: singleControlBlock,
          script: singleScript,
          version: 192,
        },
      ],
      output_key: otherOutputKey,
    },
    msg: 'A leaf script that commits to another output key is not paid',
    result: [],
  },
  a_hashlock_leaf_is_paid_with_its_hash_and_key: {
    args: {
      leaf_scripts: [{
        control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
        script: '82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac',
        version: 192,
      }],
      output_key: 'c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
    },
    msg: 'A hashlock leaf is paid with its hash and the key that it checks',
    result: [{
      control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
      fragments: [
        {
          hash: '01568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd4',
          hash_function: 'sha256',
        },
        {keys: [keyB], required: 1},
      ],
      keys: [keyB],
      leaf_hash: '3dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca',
      script: '82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac',
    }],
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const {leaf_scripts} = paidLeafScripts(args);

    strictSame(leaf_scripts, result, 'Got expected leaf scripts');

    return;
  });
});
