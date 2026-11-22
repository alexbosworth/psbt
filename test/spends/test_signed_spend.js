const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const signedSpend = require('./../../spends/signed_spend');

// Test scenarios
const tests = {
  a_nested_witness_multisig_spend_gives_its_signatures_and_scripts: {
    args: {
      script: '2200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903',
      spent: 'a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e887',
      witness: [
        '',
        '3044022062eb7a556107a7c73f45ac4ab5a1dddf6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356c7325c1ed30913e996cd3840945db12228da5f01',
        '3044022065f45ba5998b59a27ffe1a7bed016af1f1f90d54b3aa8f7450aa5f56a25103bd02207f724703ad1edb96680b284b56d4ffcb88f7fb759eabbe08aa30f29b851383d201',
        '522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae',
      ],
    },
    msg: 'A nested witness multisig spend gives its signatures and scripts',
    result: {
      redeem_script: '00208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903',
      signatures: [
        {
          hash_type: 1,
          public_key: '03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          signature: '3044022062eb7a556107a7c73f45ac4ab5a1dddf6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356c7325c1ed30913e996cd3840945db12228da5f01',
        },
        {
          hash_type: 1,
          public_key: '023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e73',
          signature: '3044022065f45ba5998b59a27ffe1a7bed016af1f1f90d54b3aa8f7450aa5f56a25103bd02207f724703ad1edb96680b284b56d4ffcb88f7fb759eabbe08aa30f29b851383d201',
        },
      ],
      unmatched_signatures: undefined,
      witness_script: '522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae',
    },
  },
  a_taproot_spend_with_an_empty_witness_is_not_supported: {
    args: {
      script: '',
      spent: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      witness: [],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A taproot spend with an empty witness is not supported',
  },
  a_scriptsig_with_a_push_past_its_end_is_not_supported: {
    args: {
      script: '4c',
      spent: '76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac',
      witness: [],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A scriptSig with a push past its end is not supported',
  },
  a_p2sh_spend_without_a_pushed_redeem_script_is_rejected: {
    args: {
      script: '',
      spent: 'a914ceeada66e21af2b6fe052985c0fdc84ffbaf58f387',
      witness: [],
    },
    err: 'ExpectedRedeemScriptForScriptHashSpend',
    msg: 'A P2SH spend without a pushed redeem script is rejected',
  },
  a_witness_script_spend_with_an_empty_witness_is_not_supported: {
    args: {
      script: '',
      spent: '00206666666666666666666666666666666666666666666666666666666666666666',
      witness: [],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A witness script spend with an empty witness is not supported',
  },
  a_witness_key_hash_spend_gives_its_signature: {
    args: {
      script: '',
      spent: '0014ca6ee81f8110eac35eae23accb6d676284f9027d',
      witness: [
        '30440220171fac3e95f5f2c98ae8c5115d71cf283683a68b23c418429e142f7dd478cc410220166d5f9e8a5a88ad154827072c38053155ce821e6f772ab0eb7c114a40512b6c01',
        '026aeb31fdbb5c3a4511611dca0bdb5545b1828edc40344af2d8c8e26190313a71',
      ],
    },
    msg: 'A witness key hash spend gives its signature',
    result: {
      redeem_script: undefined,
      signatures: [
        {
          hash_type: 1,
          public_key: '026aeb31fdbb5c3a4511611dca0bdb5545b1828edc40344af2d8c8e26190313a71',
          signature: '30440220171fac3e95f5f2c98ae8c5115d71cf283683a68b23c418429e142f7dd478cc410220166d5f9e8a5a88ad154827072c38053155ce821e6f772ab0eb7c114a40512b6c01',
        },
      ],
    },
  },
  a_p2sh_key_spend_gives_its_signature_and_redeem_script: {
    args: {
      script: '483045022100c9f095b922ee69d3508e33f5a52adb60318a906782fdea8684fdcae09034fbbf022055b61ebb9976672e5cdddeb59e2ba45d1fce0da364dcea53ec703273f2035150012321034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac',
      spent: 'a914defdc651f607ebd7fc7ae1aacde8e632f40fd64f87',
      witness: [],
    },
    msg: 'A P2SH key spend gives its signature and redeem script',
    result: {
      redeem_script: '21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac',
      signatures: [
        {
          hash_type: 1,
          public_key: '034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa',
          signature: '3045022100c9f095b922ee69d3508e33f5a52adb60318a906782fdea8684fdcae09034fbbf022055b61ebb9976672e5cdddeb59e2ba45d1fce0da364dcea53ec703273f203515001',
        },
      ],
      unmatched_signatures: undefined,
    },
  },
  a_spend_of_a_future_witness_version_is_not_supported: {
    args: {
      script: '',
      spent: '5220138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      witness: [
        '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
        '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac',
        'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A spend of a future witness version is not supported',
  },
  a_key_that_signs_twice_with_different_signatures_is_rejected: {
    args: {
      script: '',
      spent: '00207adaa71135d6244379b8db28e964a40b4a60aa7719e2ad551c6918e6f1991e90',
      witness: [
        '',
        '304402200420e26b7b27ee48e7cbad6e1714a326c17aa03b3558732ddbc90b2be59e97470220037ee0fa94635765f83b1eb7f228f60bd317fce1d25a223244f3f4c96031413401',
        '3045022100931121421a27449d960519a58422f73021052bda12a822305c47dc329100d8540220349197823d9d810591bd77a3aaec48148f4857b14741dfd43fb96d9c173dfa3001',
        '5221034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa52ae',
      ],
    },
    err: 'UnexpectedDifferentSignaturesForRepeatedKey',
    msg: 'A key that signs twice with different signatures is rejected',
  },
  a_taproot_key_spend_gives_its_signature: {
    args: {
      script: '',
      spent: '51207777777777777777777777777777777777777777777777777777777777777777',
      witness: [
        '9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a',
      ],
    },
    msg: 'A taproot key spend gives its signature',
    result: {
      key_spend_sig: '9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a',
      signatures: [],
    },
  },
  a_bare_threshold_multisig_spend_gives_unmatched_signatures: {
    args: {
      script: '00483045022100faaf93d1656de0a8e756474b4f269d7d2543df13f79a8d963de7c54fb1a7cf8b022059fdff064997ad8de225cadb03d270510d769879481873b9e66c831121529e5101',
      spent: '512102ebaf166535db620e71b4f43a6154f74e35553539bfee8ceb4754863e4ffad80a210276e6e038a6baf9f71acb56ca1494486aa91872790486f62f947b5a02580af1a052ae',
      witness: [],
    },
    msg: 'A bare threshold multisig spend gives unmatched signatures',
    result: {
      signatures: [],
      unmatched_signatures: [
        '3045022100faaf93d1656de0a8e756474b4f269d7d2543df13f79a8d963de7c54fb1a7cf8b022059fdff064997ad8de225cadb03d270510d769879481873b9e66c831121529e5101',
      ],
    },
  },
  a_witness_threshold_multisig_spend_gives_unmatched_signatures: {
    args: {
      script: '',
      spent: '0020e85d816d3c02f8834cd5c93f1d49b92363fdaea53c07f9435188a64101e6d09d',
      witness: [
        '',
        '3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303001',
        '51210202020202020202020202020202020202020202020202020202020202020202022103030303030303030303030303030303030303030303030303030303030303030352ae',
      ],
    },
    msg: 'A witness threshold multisig spend gives unmatched signatures',
    result: {
      redeem_script: undefined,
      signatures: [],
      unmatched_signatures: [
        '3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303001',
      ],
      witness_script: '51210202020202020202020202020202020202020202020202020202020202020202022103030303030303030303030303030303030303030303030303030303030303030352ae',
    },
  },
  a_taproot_leaf_spend_gives_its_leaf_script_and_signatures: {
    args: {
      script: '',
      spent: '5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      witness: [
        '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
        '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac',
        'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
      ],
    },
    msg: 'A taproot leaf spend gives its leaf script and signatures',
    result: {
      leaf_scripts: [
        {
          control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          script: '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac',
        },
      ],
      preimages: [],
      script_signatures: [
        {
          leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
          public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
          signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
        },
      ],
      signatures: [],
    },
  },
  a_witness_multisig_spend_gives_its_signatures_and_witness_script: {
    args: {
      script: '',
      spent: '00208b12e1377c3a9ed179468724d79ce9004affeaf79b93fde3f25bf2824140dbba',
      witness: [
        '',
        '30440220373fe857a531eba5e87bf145fdbbcdcf14ae5c162116d58b2e3685d2a445ae340220739d7b2992eaeadbfcfb8d083504a0f499d85ea7c0353e1a35e6e826d793711b01',
        '304402203218e05ee634a23142e4287eb8b4fbd3034c017686dc7f0a88ccd9b890b4a35f022018cb48e418536244b4af79b069a9d9d6caa9de4c7e6a8aff94b6fd38032fd92501',
        '5221024512f87fd6d35fdcb5dfd59bc03e5495802bd802530704f2df28a143ed5dcb3f2102ae77c0512ff8d7caff3c527a666917d9e4f502b50937a1f9b96cecf5869c91d252ae',
      ],
    },
    msg: 'A witness multisig spend gives its signatures and witness script',
    result: {
      redeem_script: undefined,
      signatures: [
        {
          hash_type: 1,
          public_key: '024512f87fd6d35fdcb5dfd59bc03e5495802bd802530704f2df28a143ed5dcb3f',
          signature: '30440220373fe857a531eba5e87bf145fdbbcdcf14ae5c162116d58b2e3685d2a445ae340220739d7b2992eaeadbfcfb8d083504a0f499d85ea7c0353e1a35e6e826d793711b01',
        },
        {
          hash_type: 1,
          public_key: '02ae77c0512ff8d7caff3c527a666917d9e4f502b50937a1f9b96cecf5869c91d2',
          signature: '304402203218e05ee634a23142e4287eb8b4fbd3034c017686dc7f0a88ccd9b890b4a35f022018cb48e418536244b4af79b069a9d9d6caa9de4c7e6a8aff94b6fd38032fd92501',
        },
      ],
      unmatched_signatures: undefined,
      witness_script: '5221024512f87fd6d35fdcb5dfd59bc03e5495802bd802530704f2df28a143ed5dcb3f2102ae77c0512ff8d7caff3c527a666917d9e4f502b50937a1f9b96cecf5869c91d252ae',
    },
  },
  a_p2sh_threshold_multisig_spend_gives_unmatched_signatures: {
    args: {
      script: '00473044022018e8a1e440678470a08949e4e5f1f100ba188c01395391376da0092a4f22f5cd0220320534474b8550c4ac6faccc2530fa6e803664d9bd099718fcb818306aa495be01483045022100f3f3bcea4946ceb16ce6f94ab9f61524c71a3e11e77ad93eff6ef63ca9b9c1c802201248e42bce369e9de4bc12d740ef73d514610affd7f1d2647029c1e0ae41fcda014c695221034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa2102466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f2721023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b153ae',
      spent: 'a91419130817a355e1a4df9cb1e25052d39374b83be887',
      witness: [],
    },
    msg: 'A P2SH threshold multisig spend gives unmatched signatures',
    result: {
      redeem_script: '5221034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa2102466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f2721023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b153ae',
      signatures: [],
      unmatched_signatures: [
        '3044022018e8a1e440678470a08949e4e5f1f100ba188c01395391376da0092a4f22f5cd0220320534474b8550c4ac6faccc2530fa6e803664d9bd099718fcb818306aa495be01',
        '3045022100f3f3bcea4946ceb16ce6f94ab9f61524c71a3e11e77ad93eff6ef63ca9b9c1c802201248e42bce369e9de4bc12d740ef73d514610affd7f1d2647029c1e0ae41fcda01',
      ],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => signedSpend(args), new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(signedSpend(args), result, 'Got expected result');

    return;
  });
});
