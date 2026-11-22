const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const signedTaprootSpend = require('./../../spends/signed_taproot_spend');

// Test scenarios
const tests = {
  a_leaf_spend_gives_its_leaf_script_and_script_signatures: {
    args: {
      stack: [
        Buffer.from('9b8af823e6d1b86e2da3cac843cac37f38628176a5e644a881c88ce79d9d165140fd5c08f1d832c53b0311cf876c17d8c882a0db1c55de0d0ea579f2d7a0dfed', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad029000b2', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
      ],
    },
    msg: 'A leaf spend gives its leaf script and script signatures',
    result: {
      leaf_scripts: [
        {
          control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca',
          script: '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad029000b2',
        },
      ],
      preimages: [],
      script_signatures: [
        {
          leaf_hash: '7cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          signature: '9b8af823e6d1b86e2da3cac843cac37f38628176a5e644a881c88ce79d9d165140fd5c08f1d832c53b0311cf876c17d8c882a0db1c55de0d0ea579f2d7a0dfed',
        },
      ],
    },
  },
  an_empty_witness_stack_is_not_a_supported_spend: {
    args: {
      stack: [],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'An empty witness stack is not a supported spend',
  },
  a_key_spend_gives_its_signature: {
    args: {
      stack: [
        Buffer.from('9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a', 'hex'),
      ],
    },
    msg: 'A key spend gives its signature',
    result: {
      key_spend_sig: '9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a',
    },
  },
  a_leaf_that_is_not_a_miniscript_of_fragments_is_not_supported: {
    args: {
      stack: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad51', 'hex'),
        Buffer.from('c050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A leaf that is not a miniscript of fragments is not supported',
  },
  a_witness_with_an_annex_is_not_a_supported_spend: {
    args: {
      stack: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
        Buffer.from('50', 'hex'),
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A witness with an annex is not a supported spend',
  },
  a_hashlock_leaf_spend_gives_its_preimage: {
    args: {
      stack: [
        Buffer.from('ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2', 'hex'),
        Buffer.from('489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e7', 'hex'),
        Buffer.from('82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
      ],
    },
    msg: 'A hashlock leaf spend gives its preimage',
    result: {
      leaf_scripts: [
        {
          control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
          script: '82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac',
        },
      ],
      preimages: [
        {
          hash: '01568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd4',
          hash_function: 'sha256',
          preimage: '489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e7',
        },
      ],
      script_signatures: [
        {
          leaf_hash: '3dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca',
          public_key: '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
          signature: 'ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2',
        },
      ],
    },
  },
  a_leaf_witness_without_an_element_for_each_key_is_not_supported: {
    args: {
      stack: [
        Buffer.from('c8a69e7124333268a7537a2c0dd1f7123db480572555af59f5dfcb4bea8e76f16ad625c09dda52b6cb59fd17a0082a557fc5aeac6e0c248e678ef506800f18d1', 'hex'),
        Buffer.from('1a0962c0a54ed7e8bc947c53ae879c16d32f8b6c45f26bac9a9131e495e32b83f6572ee94601da9766cadaa410dfb54fed3c0da7f051ca75235513f66e7584ed', 'hex'),
        Buffer.from('205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529c', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7', 'hex'),
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A leaf witness without an element for each key is not supported',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => signedTaprootSpend(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(signedTaprootSpend(args), result, 'Got expected result');

    return;
  });
});
