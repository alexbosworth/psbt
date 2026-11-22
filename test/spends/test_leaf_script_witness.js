const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const leafScriptWitness = require('./../../spends/leaf_script_witness');

// Test scenarios
const tests = {
  a_hashlock_leaf_with_its_preimage_and_signature_is_satisfied: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('0e6c738e4fe755a64a276418309bb5dc7e6bf36772bc0238010718e091a780da', 'hex'),
      },
      leaf_scripts: [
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
      output_key: 'c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('d4eddf2841a5aae0c04eeccd26c07f78b41968d931cd5ee2083d01a2b06489f100000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('90000000', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: '7cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          signature: Buffer.from('9b8af823e6d1b86e2da3cac843cac37f38628176a5e644a881c88ce79d9d165140fd5c08f1d832c53b0311cf876c17d8c882a0db1c55de0d0ea579f2d7a0dfed', 'hex'),
        },
      ],
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      vin: 0,
    },
    msg: 'A hashlock leaf with its preimage and signature is satisfied',
    result: {
      witness: [
        Buffer.from('9b8af823e6d1b86e2da3cac843cac37f38628176a5e644a881c88ce79d9d165140fd5c08f1d832c53b0311cf876c17d8c882a0db1c55de0d0ea579f2d7a0dfed', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad029000b2', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
      ],
    },
  },
  script_signatures_without_any_leaf_script_are_rejected: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      leaf_scripts: [],
      output_key: '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('83f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f4200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          signature: Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        },
      ],
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'ExpectedSatisfiedTaprootLeafScriptToFinalizeInput',
    msg: 'Script signatures without any leaf script are rejected',
  },
  a_relative_timelock_that_the_sequence_does_not_meet_is_rejected: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('40e736c02a102a050e1555781b4171020a4279adaa7ed9ca3cc9633a0ade9c37', 'hex'),
      },
      leaf_scripts: [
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
      output_key: 'c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('d4eddf2841a5aae0c04eeccd26c07f78b41968d931cd5ee2083d01a2b06489f100000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('64000000', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: '7cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          signature: Buffer.from('73f1bd99b3746dcc01b5cdcb743b2366ce147b40000b46a3757c3f748bcf866e36f84cae616f65d7c04782ac2fb18de76fa8ad70977cec638720d852f8cdaa8f', 'hex'),
        },
      ],
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput',
    msg: 'A relative timelock that the sequence does not meet is rejected',
  },
  a_key_leaf_with_its_signature_is_satisfied: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      leaf_scripts: [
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
      output_key: '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('83f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f4200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          signature: Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        },
        {
          leaf_hash: '15fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          public_key: '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
          signature: Buffer.from('1a0962c0a54ed7e8bc947c53ae879c16d32f8b6c45f26bac9a9131e495e32b83f6572ee94601da9766cadaa410dfb54fed3c0da7f051ca75235513f66e7584ed', 'hex'),
        },
        {
          leaf_hash: '15fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          public_key: '80164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1',
          signature: Buffer.from('c8a69e7124333268a7537a2c0dd1f7123db480572555af59f5dfcb4bea8e76f16ad625c09dda52b6cb59fd17a0082a557fc5aeac6e0c248e678ef506800f18d1', 'hex'),
        },
      ],
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      vin: 0,
    },
    msg: 'A key leaf with its signature is satisfied',
    result: {
      witness: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
      ],
    },
  },
  an_invalid_signature_of_a_leaf_key_is_rejected: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      leaf_scripts: [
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
      output_key: '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('83f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f4200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: '15fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          public_key: '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
          signature: Buffer.from('1a0962c0a54ed7e8bc947c53ae879c16d32f8b6c45f26bac9a9131e495e32b83f6572ee94601da9766cadaa410dfb54fed3c0da7f051ca75235513f66e7584ed', 'hex'),
        },
        {
          leaf_hash: '15fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          public_key: '80164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1',
          signature: Buffer.from('c8069e7124333268a7537a2c0dd1f7123db480572555af59f5dfcb4bea8e76f16ad625c09dda52b6cb59fd17a0082a557fc5aeac6e0c248e678ef506800f18d1', 'hex'),
        },
      ],
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'ExpectedValidTaprootLeafSignatureToFinalizeInput',
    msg: 'An invalid signature of a leaf key is rejected',
  },
  a_hashlock_without_its_preimage_is_rejected: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      leaf_scripts: [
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
      output_key: 'c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('d4eddf2841a5aae0c04eeccd26c07f78b41968d931cd5ee2083d01a2b06489f100000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: '3dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca',
          public_key: '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
          signature: Buffer.from('ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2', 'hex'),
        },
      ],
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'ExpectedPreimageForTaprootLeafHashlockToFinalizeInput',
    msg: 'A hashlock without its preimage is rejected',
  },
  a_k_of_n_leaf_without_k_signatures_is_rejected: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      leaf_scripts: [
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
      output_key: '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('83f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f4200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      preimages: new Map([]),
      signatures: [
        {
          leaf_hash: '15fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          public_key: '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
          signature: Buffer.from('1a0962c0a54ed7e8bc947c53ae879c16d32f8b6c45f26bac9a9131e495e32b83f6572ee94601da9766cadaa410dfb54fed3c0da7f051ca75235513f66e7584ed', 'hex'),
        },
      ],
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'ExpectedMoreTaprootLeafSignaturesToFinalizeInput',
    msg: 'A k of n leaf without k signatures is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => leafScriptWitness(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(leafScriptWitness(args), result, 'Got expected result');

    return;
  });
});
