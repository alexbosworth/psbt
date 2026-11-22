const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const leafSigningKeys = require('./../../spends/leaf_signing_keys');

// Test scenarios
const tests = {
  a_signing_key_that_a_leaf_checks_signs_the_leaf: {
    args: {
      input: {
        taproot_control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
        taproot_internal_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
        taproot_leaf_script: '82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac',
        taproot_leaf_scripts: [
          {
            control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca',
            script: '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad029000b2',
            version: 192,
          },
          {
            control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
            script: '82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac',
            version: 192,
          },
        ],
        taproot_leaf_version: 192,
        taproot_root_hash: '713545d98f0696bc9e03158cb9e2fb6ad235935f093ae7d557a0b184e1ad4324',
        witness_utxo: {
          script_pub: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
          tokens: 100000,
        },
      },
      keys: new Map([
        [
          '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          {
            private_key: Buffer.from('6a8662e809033e9af0e4a3642d3a3fdeea97c517ac7a3d683660f61f8745de2f', 'hex'),
            public_key: Buffer.from('028a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8', 'hex'),
          },
        ],
      ]),
      output_key: 'c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
    },
    msg: 'A signing key that a leaf checks signs the leaf',
    result: {
      keys: [
        {
          leaf_hash: '7cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
          private_key: Buffer.from('6a8662e809033e9af0e4a3642d3a3fdeea97c517ac7a3d683660f61f8745de2f', 'hex'),
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
        },
      ],
    },
  },
  an_input_without_leaf_scripts_has_no_leaf_signing_keys: {
    args: {
      input: {
        witness_utxo: {
          script_pub: '51207777777777777777777777777777777777777777777777777777777777777777',
          tokens: 100000,
        },
      },
      keys: new Map([
        [
          '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          {
            private_key: Buffer.from('2c6ba77e9184c5b6c6215f84ef0e00558884dec7d23a027f0573d11bf77aff46', 'hex'),
            public_key: Buffer.from('029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f', 'hex'),
          },
        ],
      ]),
      output_key: '7777777777777777777777777777777777777777777777777777777777777777',
    },
    msg: 'An input without leaf scripts has no leaf signing keys',
    result: {
      keys: [],
    },
  },
  a_key_that_already_signed_a_leaf_does_not_sign_it_again: {
    args: {
      input: {
        taproot_control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
        taproot_internal_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
        taproot_leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
        taproot_leaf_public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
        taproot_leaf_script: '205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529c',
        taproot_leaf_scripts: [
          {
            control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
            script: '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac',
            version: 192,
          },
          {
            control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
            script: '205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529c',
            version: 192,
          },
        ],
        taproot_leaf_version: 192,
        taproot_root_hash: '39d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e3732',
        taproot_script_signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
        taproot_script_signatures: [
          {
            hash_type: 0,
            leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
            public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
            signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
          },
        ],
        witness_utxo: {
          script_pub: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
          tokens: 100000,
        },
      },
      keys: new Map([
        [
          '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          {
            private_key: Buffer.from('6a8662e809033e9af0e4a3642d3a3fdeea97c517ac7a3d683660f61f8745de2f', 'hex'),
            public_key: Buffer.from('028a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8', 'hex'),
          },
        ],
      ]),
      output_key: '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
    },
    msg: 'A key that already signed a leaf does not sign it again',
    result: {
      keys: [],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(leafSigningKeys(args), result, 'Got expected result');

    return;
  });
});
