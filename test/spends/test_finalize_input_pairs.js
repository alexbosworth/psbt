const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const finalizeInputPairs = require('./../../spends/finalize_input_pairs');

// Test scenarios
const tests = {
  a_taproot_leaf_spend_is_finalized: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('45d53059a08460fcfce808847dd9fef658aae32d5d9fa69a9b50099b94239e7a', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('0b01568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd4', 'hex'),
          value: Buffer.from('489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e7', 'hex'),
        },
        {
          type: Buffer.from('145a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f563dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
          value: Buffer.from('ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
          value: Buffer.from('82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56acc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('713545d98f0696bc9e03158cb9e2fb6ad235935f093ae7d557a0b184e1ad4324', 'hex'),
        },
      ],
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
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    msg: 'A taproot leaf spend is finalized',
    result: {
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('08', 'hex'),
          value: Buffer.from('0440ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d220489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e74982012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac41c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
        },
      ],
    },
  },
  a_finalized_input_drops_its_musig2_fields: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('45d53059a08460fcfce808847dd9fef658aae32d5d9fa69a9b50099b94239e7a', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('0b01568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd4', 'hex'),
          value: Buffer.from('489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e7', 'hex'),
        },
        {
          type: Buffer.from('145a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f563dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
          value: Buffer.from('ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
          value: Buffer.from('82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56acc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('713545d98f0696bc9e03158cb9e2fb6ad235935f093ae7d557a0b184e1ad4324', 'hex'),
        },
        {
          type: Buffer.from('1a02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
          value: Buffer.from('03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'hex'),
        },
        {
          type: Buffer.from('1b03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
          value: Buffer.from('02dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd03eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', 'hex'),
        },
        {
          type: Buffer.from('1c03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'),
          value: Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'hex'),
        },
      ],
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
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    msg: 'A finalized input drops its MuSig2 fields',
    result: {
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('08', 'hex'),
          value: Buffer.from('0440ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d220489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e74982012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac41c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
        },
      ],
    },
  },
  a_leaf_spend_with_an_invalid_key_spend_signature_is_finalized: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('45d53059a08460fcfce808847dd9fef658aae32d5d9fa69a9b50099b94239e7a', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('0b01568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd4', 'hex'),
          value: Buffer.from('489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e7', 'hex'),
        },
        {
          type: Buffer.from('13', 'hex'),
          value: Buffer.from('1d5cf65e168b779bd48e5d75ba1370ba0d666712aa2fea71bed7a8312dc2a5435f742b9e61b23beb9e3518e8a89fb03346447139941d824ec826881c90d42a0e', 'hex'),
        },
        {
          type: Buffer.from('145a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f563dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
          value: Buffer.from('ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
          value: Buffer.from('82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56acc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('713545d98f0696bc9e03158cb9e2fb6ad235935f093ae7d557a0b184e1ad4324', 'hex'),
        },
      ],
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
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    msg: 'A leaf spend is finalized when the key spend signature is invalid',
    result: {
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('08', 'hex'),
          value: Buffer.from('0440ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d220489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e74982012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac41c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
        },
      ],
    },
  },
  a_signed_input_is_finalized: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('34e09e94f3ae8c84b5fc79fb8b023b7adfc5fe10e1c623e9ce3c948fddb64028', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('00', 'hex'),
          value: Buffer.from('0200000001eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000000000ffffffff01a08601000000000017a914ec8f3d9c2763a0997a465b968d99db47e82e69d28700000000', 'hex'),
        },
        {
          type: Buffer.from('02034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          value: Buffer.from('3044022008646a7d527f5b383f759c7780c72a3f391a2c5b07d631f9dd3b32be43a1c67002201a7142f930767c618c8792c9be79d70de1595193010d296d72b4f1592435fb0401', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
        {
          type: Buffer.from('04', 'hex'),
          value: Buffer.from('0014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('4fd74b1ced608aaed1a0b8e8f70e0c2ae246ce31452e33a749a7fb695b4ef71200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: 'a914ec8f3d9c2763a0997a465b968d99db47e82e69d287',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('68d4f2efaf862b549eea5a2795b25f57f07b4e68e38c5d81b564a50e6d55919d', 'hex'),
        scripts: Buffer.from('e5338ab55be47c1c2deb70e16dc08cb177ce4e58a59163725aa3dc8c8961b11e', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    msg: 'A signed input is finalized',
    result: {
      pairs: [
        {
          type: Buffer.from('00', 'hex'),
          value: Buffer.from('0200000001eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000000000ffffffff01a08601000000000017a914ec8f3d9c2763a0997a465b968d99db47e82e69d28700000000', 'hex'),
        },
        {
          type: Buffer.from('07', 'hex'),
          value: Buffer.from('160014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
        },
        {
          type: Buffer.from('08', 'hex'),
          value: Buffer.from('02473044022008646a7d527f5b383f759c7780c72a3f391a2c5b07d631f9dd3b32be43a1c67002201a7142f930767c618c8792c9be79d70de1595193010d296d72b4f1592435fb040121034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
        },
      ],
    },
  },
  an_input_without_signatures_is_not_finalized: {
    args: {
      hashes: {
        outputs: Buffer.from('f90e549aea66c16e0e4450591709eea44b729a128d50cfc64ac7809c0ed9406a', 'hex'),
        prevouts: Buffer.from('5fe21ec893353ec99498067c98ae3f2dfba9d66bb77658d975ad7293172b90f1', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('f00102030405060708', 'hex'),
          value: Buffer.from('0f0102030405060708090a0b0c0d0e0f', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('0000000000000000036a01aa', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {},
      taproot_hashes: {
        outputs: Buffer.from('fcab0130b8a44ad5a26c51045417baab63636886140d7481fd4edb79ed45f14c', 'hex'),
        prevouts: Buffer.from('18e9e8dc48ff23fe7c40ee7a8a37980379f0c32a21f2c20d6f8694a1d49e2d89', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedSignaturesForFinalizedTransaction',
    msg: 'An input without signatures is not finalized',
  },
  an_input_without_its_spent_output_is_not_finalized: {
    args: {
      hashes: {
        outputs: Buffer.from('f90e549aea66c16e0e4450591709eea44b729a128d50cfc64ac7809c0ed9406a', 'hex'),
        prevouts: Buffer.from('5fe21ec893353ec99498067c98ae3f2dfba9d66bb77658d975ad7293172b90f1', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('13', 'hex'),
          value: Buffer.from('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('0000000000000000036a01aa', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {},
      taproot_hashes: {
        outputs: Buffer.from('fcab0130b8a44ad5a26c51045417baab63636886140d7481fd4edb79ed45f14c', 'hex'),
        prevouts: Buffer.from('18e9e8dc48ff23fe7c40ee7a8a37980379f0c32a21f2c20d6f8694a1d49e2d89', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedSpentOutputToFinalizeInput',
    msg: 'An input without its spent output is not finalized',
  },
  a_key_spend_without_the_outputs_of_every_input_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('03938612e0721dfa2bd357f28300ec9346dcc91c9efd123660fbc730e271d1c0', 'hex'),
        sequences: Buffer.from('752adad0a7b9ceca853768aebb6965eca126a62965f698a0c1bc43d83db632ad', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a0860100000000002251206930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82', 'hex'),
        },
        {
          type: Buffer.from('13', 'hex'),
          value: Buffer.from('e5abf9668bf8d77e9f33ee63994e7fb02c8cd142dd1ad04a0d1e8e48c2871784d1e276a869ff35d79cb18679bf1c4075d6152c1d574c47e1900fef132b102eed', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('ebd0958011f98d17bb320027a2b8243e350639bea5ce68e999f0bf3bb381a11a00000000', 'hex'),
          Buffer.from('c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c900000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '51206930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82',
        tokens: 100000,
      },
      taproot_hashes: {
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('62edbb671965cabd090707fbc2b53b3f276faba96c25a5a570301b09677a50a1', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedSpentOutputsOfInputsToHashTaprootSignature',
    msg: 'A key spend without the outputs of every input is rejected',
  },
  a_redeem_script_over_520_bytes_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('2b631b5ec3ba1bc2cc418f2006771154a4f236391b1ae286975dbc31c60143df', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('00', 'hex'),
          value: Buffer.from('0200000001e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e10000000000ffffffff01a08601000000000017a91405394e3c2351edbf1b2157d9332f1fab2e9b8e968700000000', 'hex'),
        },
        {
          type: Buffer.from('02031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f', 'hex'),
          value: Buffer.from('3044022019d2fb8629b72c9546bf576ce5fdfc5dddda5d021ee472917a773014ba6d7a05022024717aabe30ecc5ba60d5aa501b752094124b458a1dd263ba9119cb804fc5e8a01', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
        {
          type: Buffer.from('04', 'hex'),
          value: Buffer.from('5151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151515151', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('943222ae6d518357c4d0243d5d859dc87b60bbedc49dc37d1ba8953e7a7f22dc00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: 'a91405394e3c2351edbf1b2157d9332f1fab2e9b8e9687',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('9023b5a1117831835b7cc44b19892d453fea866cf50f4dee8faf05e787e9f78b', 'hex'),
        scripts: Buffer.from('7a0bd47fe0988291068f050fbe5c3972684f1c1745255b0d3c35b08edbcea2fa', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'UnexpectedOversizedRedeemScriptToFinalizeInput',
    msg: 'A redeem script over 520 bytes is rejected',
  },
  an_invalid_taproot_key_spend_signature_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('fba28f3e2bd766e71b17e92011d92c97b550804830200d175e9b0abf4ea1aaa2', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a0860100000000002251206930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82', 'hex'),
        },
        {
          type: Buffer.from('13', 'hex'),
          value: Buffer.from('1d5cf65e168b779bd48e5d75ba1370ba0d666712aa2fea71bed7a8312dc2a5435f742b9e61b23beb9e3518e8a89fb03346447139941d824ec826881c90d42a0e', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('be4f7a3e14da3cfec34dd575e00f0490116e7dd87e18b430a9342cf756c6d4bd00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '51206930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('f7e7dedf7f88eb2a1d6b67e4e46889766784ec70f2e5ea61f2777ef9203b072e', 'hex'),
        scripts: Buffer.from('a78ea775d125956e849611ff68be441bfefb22bb9a8f35ef2939abc5c6f27aef', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedValidTaprootKeySpendSignatureToFinalizeInput',
    msg: 'An invalid taproot key spend signature is rejected',
  },
  a_signature_with_another_sighash_type_than_the_input_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('f90e549aea66c16e0e4450591709eea44b729a128d50cfc64ac7809c0ed9406a', 'hex'),
        prevouts: Buffer.from('5a5aac977cb6496ef95d750b5450e06f8d993c89241e0e7e14b5ba62b2b0c77b', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('02029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f', 'hex'),
          value: Buffer.from('304402206f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d022021711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c83', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a0860100000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('a761bc70d231afbf215da1123740c58454632f240514d03c2566c441b04a997400000000', 'hex'),
        ],
        outputs: [
          Buffer.from('0000000000000000036a01aa', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('fcab0130b8a44ad5a26c51045417baab63636886140d7481fd4edb79ed45f14c', 'hex'),
        prevouts: Buffer.from('ed2eff44f0100f3b6a0259a00ea836a528dd176211bcfbc5095a9e1e12530052', 'hex'),
        scripts: Buffer.from('a8dd3bfee6be08699422cf32e179f2886519d30f29c0481f748a4f87afce4337', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'UnexpectedSigHashTypeForInputSignature',
    msg: 'A signature with another sighash type than the input is rejected',
  },
  a_nested_witness_script_input_without_its_script_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('e217f8c3676ae89659fb282c49e85eb503a3aa78d72c92ede1f1426de90d2520', 'hex'),
        prevouts: Buffer.from('96d56a15169e1a4dc7dac7c9473b4bc8287d1955de423f1c0eaaf17213ff78d7', 'hex'),
        sequences: Buffer.from('752adad0a7b9ceca853768aebb6965eca126a62965f698a0c1bc43d83db632ad', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('50c300000000000017a91472c44f957fc011d97e3406667dca5b1c930c402687', 'hex'),
        },
        {
          type: Buffer.from('020279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
          value: Buffer.from('3044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01', 'hex'),
        },
        {
          type: Buffer.from('04', 'hex'),
          value: Buffer.from('00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a000000000', 'hex'),
          Buffer.from('a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100000000', 'hex'),
        ],
        outputs: [
          Buffer.from('a0860100000000001600141010101010101010101010101010101010101010', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: 'a91472c44f957fc011d97e3406667dca5b1c930c402687',
        tokens: 50000,
      },
      taproot_hashes: {
        outputs: Buffer.from('89701f7ffc34d97f99cb55e23a5be9984571a6109a63e898e434b69d32a96486', 'hex'),
        prevouts: Buffer.from('b5c28fb7568806f8d8d6af83977605832dad7a1bbeb2f284b8bae6e80df99f81', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedWitnessScriptToFinalizeInput',
    msg: 'A nested witness script input without its script is rejected',
  },
  a_signature_of_a_key_that_is_not_paid_is_not_used: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('06ed9a249063cbf78034dd7bac9e90eb088eb9ca63d6bab12ab21a3a50d6abbd', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
        },
        {
          type: Buffer.from('0202466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27', 'hex'),
          value: Buffer.from('3044022072781a354748c6b774752e9ad0414af0660eb9bdb6a097c26170b98401df2b870220299ecda72b465820177340c6e87ad2758f983a98f917bfff3b590644ce4da16401', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('62d51222e354d9a4e148c8b8cacd401dbaf374097ba551aa0a1d23493684a89400000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '0014fc7250a211deddc70ee5a2738de5f07817351cef',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('df9934a61b9c8550664cca094830e16cf441b5995b83775f807879fe2be8a694', 'hex'),
        scripts: Buffer.from('31db40eb173b1b50ac42e2b238ab212b068d6f348ce2b90948a955263eded1c3', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedSignatureForPaidPublicKey',
    msg: 'A signature of a key that is not paid is not used',
  },
  an_invalid_signature_of_the_paid_key_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('06ed9a249063cbf78034dd7bac9e90eb088eb9ca63d6bab12ab21a3a50d6abbd', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
        },
        {
          type: Buffer.from('02034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          value: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('62d51222e354d9a4e148c8b8cacd401dbaf374097ba551aa0a1d23493684a89400000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '0014fc7250a211deddc70ee5a2738de5f07817351cef',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('df9934a61b9c8550664cca094830e16cf441b5995b83775f807879fe2be8a694', 'hex'),
        scripts: Buffer.from('31db40eb173b1b50ac42e2b238ab212b068d6f348ce2b90948a955263eded1c3', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedValidSignatureForPaidPublicKey',
    msg: 'An invalid signature of the paid key is rejected',
  },
  sighash_single_without_an_output_at_the_index_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('050220f97525e5e5ae306948fafc51efe01795aac44a5c2df09804958b5d1926', 'hex'),
        sequences: Buffer.from('752adad0a7b9ceca853768aebb6965eca126a62965f698a0c1bc43d83db632ad', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a08601000000000022512090999dbbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555', 'hex'),
        },
        {
          type: Buffer.from('13', 'hex'),
          value: Buffer.from('09943fe9fcd9d277d361b5c3d30254f83acd6cc94c907d5c0d74dff52383c8a08b0a809d43529b91f18afa0521085d1ed22c4ff808bee7bdea0ba6fb08e6fe7603', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('2de6022125a9dd789082ccd93b50ab4bb5857c19fd19d2cf703771d4d5f83dcb00000000', 'hex'),
          Buffer.from('2de6022125a9dd789082ccd93b50ab4bb5857c19fd19d2cf703771d4d5f83dcb01000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '512090999dbbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('5d1e0ce0a49dbf890770b4e728f0e37e00b10a1e1f68f4a6bbbc27b93d81b6b5', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('6b25ea52ac3293a4d3e3ecad75e5d688964e73d107090c7511b8c43e9399cfbe', 'hex'),
        scripts: Buffer.from('67d5cc2d453b805b385344e594900b293d0c2579c8248567872cb217d2fbad46', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      vin: 1,
    },
    err: 'ExpectedOutputForInputSigningWithSigHashSingle',
    msg: 'SIGHASH_SINGLE without an output at the index is rejected',
  },
  a_taproot_output_with_only_an_ecdsa_signature_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('b00e02d420eb4022968753893fcc1c26cc6edf1e27e0e96ce087247bc8fbe760', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a0860100000000002251207777777777777777777777777777777777777777777777777777777777777777', 'hex'),
        },
        {
          type: Buffer.from('02034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          value: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('7d095891855f3c86759ff34d6d088715e7ddd024e21da0a0b57b379d12b198f000000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '51207777777777777777777777777777777777777777777777777777777777777777',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('939b725bc8e45abafd715737b9721129b6787d79d9fd1b63c8cc15fdae752fd4', 'hex'),
        scripts: Buffer.from('8c15a87b18869576a619f433ed028c30c9e8de1cc58cec57267ee282b7a5fa6a', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedTaprootKeySpendSignatureToFinalizeInput',
    msg: 'A taproot output with only an ECDSA signature is rejected',
  },
  a_future_witness_version_is_not_supported: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('98c5420e2cfce34696081bcfb61c3f0a6f04a1e84030739fbd588fc4a247f95f', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a0860100000000002252207777777777777777777777777777777777777777777777777777777777777777', 'hex'),
        },
        {
          type: Buffer.from('02034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          value: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('d8bc0faa47ec8632dc7f47950e9e6e13336786f92e6d971b01b5674f0057ad8a00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: '52207777777777777777777777777777777777777777777777777777777777777777',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('7fcc62766379b25ea14a45a9c4b43e1c2051f8b91f1bf9eb27fc9749d685865d', 'hex'),
        scripts: Buffer.from('46e79ce3a9e9a582d0a9f5060cb322424dfed9e1de6e2daa074fb67d29b41642', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'UnsupportedScriptTypeToFinalize',
    msg: 'A future witness version is not supported',
  },
  a_script_signature_without_its_leaf_script_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('d96fb58becad4eb90bb3df4a85d59a2a37e9a70b2779c7c5aeac21a72b062e94', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d', 'hex'),
        },
        {
          type: Buffer.from('148a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7', 'hex'),
          value: Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        },
      ],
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
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedSatisfiedTaprootLeafScriptToFinalizeInput',
    msg: 'A script signature without its leaf script is rejected',
  },
  a_p2sh_input_without_its_redeem_script_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9b49132e76d27280577f84622dc3d03c8e391e47cb47cf57c5eb47935b1bac00', 'hex'),
        prevouts: Buffer.from('29397b51f596bbb3e2b47894080635928a58356a14d906bea0e6969c72badf16', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('00', 'hex'),
          value: Buffer.from('0200000001eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000000000ffffffff01a08601000000000017a91419130817a355e1a4df9cb1e25052d39374b83be88700000000', 'hex'),
        },
        {
          type: Buffer.from('02034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          value: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('cc973ef108bb0e275e372454b250b0dadc8a40bf1a6d428d098798ec6a8b6bca00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: 'a91419130817a355e1a4df9cb1e25052d39374b83be887',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('4be4eda91a6ca102f2916ff9732b3bde05ec0643a2a4196d7680b5392c91977e', 'hex'),
        scripts: Buffer.from('2f7e23931202ef5b1744a1dd33ecf94104740ea713de06593c22528f93e558fb', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedRedeemScriptToFinalizeInput',
    msg: 'A P2SH input without its redeem script is rejected',
  },
  a_multisig_without_enough_signatures_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('9939d0023e81139929e98eefee16c4dd1872c2186fd5d202bd9a602abc8a0b0f', 'hex'),
        prevouts: Buffer.from('861c8a8f6586221336dddd1001cf7a681d5e80bba17a475efee507241050f684', 'hex'),
        sequences: Buffer.from('752adad0a7b9ceca853768aebb6965eca126a62965f698a0c1bc43d83db632ad', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('00c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e887', 'hex'),
        },
        {
          type: Buffer.from('0203089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc', 'hex'),
          value: Buffer.from('3044022062eb7a556107a7c73f45ac4ab5a1dddf6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356c7325c1ed30913e996cd3840945db12228da5f01', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
        {
          type: Buffer.from('04', 'hex'),
          value: Buffer.from('00208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903', 'hex'),
        },
        {
          type: Buffer.from('05', 'hex'),
          value: Buffer.from('522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae', 'hex'),
        },
        {
          type: Buffer.from('06023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e73', 'hex'),
          value: Buffer.from('d90c6a4f000000800000008003000080', 'hex'),
        },
        {
          type: Buffer.from('0603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc', 'hex'),
          value: Buffer.from('d90c6a4f000000800000008002000080', 'hex'),
        },
      ],
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('58e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7500000000', 'hex'),
          Buffer.from('838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d01000000', 'hex'),
        ],
        outputs: [
          Buffer.from('70aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d', 'hex'),
          Buffer.from('00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: {
        script: 'a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e887',
        tokens: 200000000,
      },
      taproot_hashes: {
        amounts: Buffer.from('dfda541f45e49ebe7134ed49eb454ce7c07e769084538d12674e0fe7aef054c9', 'hex'),
        outputs: Buffer.from('65ec54631051ef66292f1032d095d6f329e8f6b843425a24f342c160128788b4', 'hex'),
        prevouts: Buffer.from('3a832af49e0ee63bdec6560d8b98c8286d3b4cc8735fcbd3a6a411d9b17b6efe', 'hex'),
        scripts: Buffer.from('fda44537901a41e09a89a262a7cba5dc249f4d2d021b2fb52d8a334952dde7b8', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      vin: 1,
    },
    err: 'ExpectedAdditionalSignatures',
    msg: 'A multisig without enough signatures is rejected',
  },
  a_relative_timelock_that_the_sequence_does_not_meet_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('45d53059a08460fcfce808847dd9fef658aae32d5d9fa69a9b50099b94239e7a', 'hex'),
        sequences: Buffer.from('eed694112014cf73dfb7ac9798b4afd87d08362ff166449c3be13237ce771847', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('148a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d87cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
          value: Buffer.from('73f1bd99b3746dcc01b5cdcb743b2366ce147b40000b46a3757c3f748bcf866e36f84cae616f65d7c04782ac2fb18de76fa8ad70977cec638720d852f8cdaa8f', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
          value: Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad029000b2c0', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
          value: Buffer.from('82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56acc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('713545d98f0696bc9e03158cb9e2fb6ad235935f093ae7d557a0b184e1ad4324', 'hex'),
        },
      ],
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
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('40e736c02a102a050e1555781b4171020a4279adaa7ed9ca3cc9633a0ade9c37', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput',
    msg: 'A relative timelock that the sequence does not meet is rejected',
  },
  a_hashlock_without_its_preimage_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('45d53059a08460fcfce808847dd9fef658aae32d5d9fa69a9b50099b94239e7a', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5', 'hex'),
        },
        {
          type: Buffer.from('145a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f563dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
          value: Buffer.from('ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca', 'hex'),
          value: Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ad029000b2c0', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58', 'hex'),
          value: Buffer.from('82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56acc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('713545d98f0696bc9e03158cb9e2fb6ad235935f093ae7d557a0b184e1ad4324', 'hex'),
        },
      ],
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
      spent: {
        script: '5120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec5',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8624467bfdb340f775a1cdddcc15293e3352809b20098fea38f141909718bed1', 'hex'),
        scripts: Buffer.from('0cc8ca6ab47d278f0edf8a6d3111d4b58225f2983ec34894b625874c26839fa9', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedPreimageForTaprootLeafHashlockToFinalizeInput',
    msg: 'A hashlock without its preimage is rejected',
  },
  a_k_of_n_leaf_without_k_signatures_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('d96fb58becad4eb90bb3df4a85d59a2a37e9a70b2779c7c5aeac21a72b062e94', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d', 'hex'),
        },
        {
          type: Buffer.from('145a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f5615fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
          value: Buffer.from('1a0962c0a54ed7e8bc947c53ae879c16d32f8b6c45f26bac9a9131e495e32b83f6572ee94601da9766cadaa410dfb54fed3c0da7f051ca75235513f66e7584ed', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
          value: Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc0', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7', 'hex'),
          value: Buffer.from('205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('39d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e3732', 'hex'),
        },
      ],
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
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedMoreTaprootLeafSignaturesToFinalizeInput',
    msg: 'A k of n leaf without k signatures is rejected',
  },
  an_invalid_signature_of_a_leaf_key_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('686afadcf68fde0b251d8f5f9db192e6a43bacbadb5b6fbfef8a3de073b2b478', 'hex'),
        prevouts: Buffer.from('d96fb58becad4eb90bb3df4a85d59a2a37e9a70b2779c7c5aeac21a72b062e94', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d', 'hex'),
        },
        {
          type: Buffer.from('145a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f5615fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
          value: Buffer.from('1a0962c0a54ed7e8bc947c53ae879c16d32f8b6c45f26bac9a9131e495e32b83f6572ee94601da9766cadaa410dfb54fed3c0da7f051ca75235513f66e7584ed', 'hex'),
        },
        {
          type: Buffer.from('1480164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af115fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
          value: Buffer.from('c8069e7124333268a7537a2c0dd1f7123db480572555af59f5dfcb4bea8e76f16ad625c09dda52b6cb59fd17a0082a557fc5aeac6e0c248e678ef506800f18d1', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
          value: Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc0', 'hex'),
        },
        {
          type: Buffer.from('15c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7', 'hex'),
          value: Buffer.from('205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc0', 'hex'),
        },
        {
          type: Buffer.from('17', 'hex'),
          value: Buffer.from('50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0', 'hex'),
        },
        {
          type: Buffer.from('18', 'hex'),
          value: Buffer.from('39d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e3732', 'hex'),
        },
      ],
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
      spent: {
        script: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
        tokens: 100000,
      },
      taproot_hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b4b20b4daabbebd446d67a1da6c40b27796a76e7ce3b2c1b8a1784ced21a9ec8', 'hex'),
        prevouts: Buffer.from('8c33867668a6a885664b0f3f584ff1cefd86ab61f98ea619b6cc89ccb66b1eab', 'hex'),
        scripts: Buffer.from('775aac7cecf3259c979d31a68bdd44e9302f64a26884ad27ae73c493bf925a0f', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      vin: 0,
    },
    err: 'ExpectedValidTaprootLeafSignatureToFinalizeInput',
    msg: 'An invalid signature of a leaf key is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => finalizeInputPairs(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(finalizeInputPairs(args), result, 'Got expected result');

    return;
  });
});
