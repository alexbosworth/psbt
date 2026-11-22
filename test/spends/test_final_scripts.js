const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const finalScripts = require('./../../spends/final_scripts');

// Test scenarios
const tests = {
  a_witness_script_output_without_its_witness_script_is_rejected: {
    args: {
      redeem: undefined,
      script: Buffer.from('0020090e494a0afd279cb8de52b66664aed6fde1021cf0fede59088653fbb87dfe46', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedWitnessScriptToFinalizeInput',
    msg: 'A witness script output without its witness script is rejected',
  },
  a_p2sh_output_paying_to_a_key_hash_gets_a_scriptsig: {
    args: {
      redeem: Buffer.from('76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac', 'hex'),
      script: Buffer.from('a9143161c7bac54b3849b493ddd011b8549345df8baa87', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('30440220412d28d454f84ebb1d6b1c65a7f2ef37252ae79a4b95ceb8eb4ae01e12c3902b022007189e6b0e39a7d2fb17e742367885d2473b0e83250337fea00536154329bde901', 'hex'),
        },
      ],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    msg: 'A P2SH output paying to a key hash gets a scriptSig',
    result: {
      script_sig: Buffer.from('4730440220412d28d454f84ebb1d6b1c65a7f2ef37252ae79a4b95ceb8eb4ae01e12c3902b022007189e6b0e39a7d2fb17e742367885d2473b0e83250337fea00536154329bde90121034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa1976a914fc7250a211deddc70ee5a2738de5f07817351cef88ac', 'hex'),
    },
  },
  a_taproot_output_without_any_signatures_is_rejected: {
    args: {
      redeem: undefined,
      script: Buffer.from('51207777777777777777777777777777777777777777777777777777777777777777', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedTaprootKeySpendSignatureToFinalizeInput',
    msg: 'A taproot output without any signatures is rejected',
  },
  a_taproot_program_nested_in_p2sh_is_not_supported: {
    args: {
      redeem: Buffer.from('51207777777777777777777777777777777777777777777777777777777777777777', 'hex'),
      script: Buffer.from('a9147f4e237e58bfec0236d2fdfca685b8d37ae8f21d87', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'UnsupportedScriptTypeToFinalize',
    msg: 'A taproot program nested in P2SH is not supported',
  },
  a_key_hash_output_without_a_signature_is_rejected: {
    args: {
      redeem: undefined,
      script: Buffer.from('0014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedSignatureForPaidPublicKey',
    msg: 'A key hash output without a signature is rejected',
  },
  a_p2sh_output_without_its_redeem_script_is_rejected: {
    args: {
      redeem: undefined,
      script: Buffer.from('a91419130817a355e1a4df9cb1e25052d39374b83be887', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedRedeemScriptToFinalizeInput',
    msg: 'A P2SH output without its redeem script is rejected',
  },
  a_version_0_program_of_another_length_is_not_supported: {
    args: {
      redeem: undefined,
      script: Buffer.from('001977777777777777777777777777777777777777777777777777', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'UnsupportedScriptTypeToFinalize',
    msg: 'A version 0 program of another length is not supported',
  },
  an_invalid_taproot_key_spend_signature_is_rejected: {
    args: {
      redeem: undefined,
      script: Buffer.from('51206930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82', 'hex'),
      signatures: [],
      tap_key_sig: {
        is_valid: false,
        signature: Buffer.from('1d5cf65e168b779bd48e5d75ba1370ba0d666712aa2fea71bed7a8312dc2a5435f742b9e61b23beb9e3518e8a89fb03346447139941d824ec826881c90d42a0e', 'hex'),
      },
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedValidTaprootKeySpendSignatureToFinalizeInput',
    msg: 'An invalid taproot key spend signature is rejected',
  },
  a_witness_script_that_pays_to_no_keys_is_not_supported: {
    args: {
      redeem: undefined,
      script: Buffer.from('00207d8ae1ce304d3ab5641b93c9feb27e9c93f6c06341c50a86069b4e697e27902c', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: Buffer.from('a820ed3809a0cd5cb3f55affd444c1249fd4c21387475ada5ddcefa2e4485038ab5787632102a1dab16c678a1610af03ee6beba27674e94a60cf05d95ba842ba0e4cdfa6c3a36702c901b1752102e9853ef895d8d9d7b28c2008cf0fb43a70ac5f48dae2992556619c79329f2e2768ac', 'hex'),
    },
    err: 'UnsupportedScriptTypeToFinalize',
    msg: 'A witness script that pays to no keys is not supported',
  },
  a_key_hash_output_gets_a_scriptsig: {
    args: {
      redeem: undefined,
      script: Buffer.from('76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('3044022006b292ae34b5c7c2717f8ee361ad5a34dcc060ae606ba71e711eace8ff959a7002206476006ef32f28730ab999af7197795c9c94af8479c3d470debaf198bb5cbd3d01', 'hex'),
        },
      ],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    msg: 'A key hash output gets a scriptSig',
    result: {
      script_sig: Buffer.from('473044022006b292ae34b5c7c2717f8ee361ad5a34dcc060ae606ba71e711eace8ff959a7002206476006ef32f28730ab999af7197795c9c94af8479c3d470debaf198bb5cbd3d0121034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
    },
  },
  a_taproot_output_without_a_key_spend_uses_the_leaf_witness: {
    args: {
      redeem: undefined,
      script: Buffer.from('5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d', 'hex'),
      signatures: [],
      tap_key_sig: undefined,
      tap_leaf_witness: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
      ],
      witness: undefined,
    },
    msg: 'A taproot output without a key spend uses the leaf witness',
    result: {
      witness: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
      ],
    },
  },
  an_invalid_key_spend_signature_uses_the_leaf_witness: {
    args: {
      redeem: undefined,
      script: Buffer.from('5120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d', 'hex'),
      signatures: [],
      tap_key_sig: {
        is_valid: false,
        signature: Buffer.from('1d5cf65e168b779bd48e5d75ba1370ba0d666712aa2fea71bed7a8312dc2a5435f742b9e61b23beb9e3518e8a89fb03346447139941d824ec826881c90d42a0e', 'hex'),
      },
      tap_leaf_witness: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
      ],
      witness: undefined,
    },
    msg: 'An invalid key spend signature uses the leaf witness',
    result: {
      witness: [
        Buffer.from('60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1', 'hex'),
        Buffer.from('208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac', 'hex'),
        Buffer.from('c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92', 'hex'),
      ],
    },
  },
  an_invalid_signature_of_the_paid_key_is_rejected: {
    args: {
      redeem: undefined,
      script: Buffer.from('0014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
      signatures: [
        {
          is_valid: false,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
      ],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedValidSignatureForPaidPublicKey',
    msg: 'An invalid signature of the paid key is rejected',
  },
  a_multisig_without_enough_signatures_is_rejected: {
    args: {
      redeem: Buffer.from('5221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae', 'hex'),
      script: Buffer.from('a9140fb9463421696b82c833af241c78c17ddbde493487', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f', 'hex'),
          signature: Buffer.from('3044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01', 'hex'),
        },
      ],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    err: 'ExpectedAdditionalSignatures',
    msg: 'A multisig without enough signatures is rejected',
  },
  a_nested_witness_output_gets_a_scriptsig_and_a_witness: {
    args: {
      redeem: Buffer.from('0014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
      script: Buffer.from('a914ec8f3d9c2763a0997a465b968d99db47e82e69d287', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('3044022008646a7d527f5b383f759c7780c72a3f391a2c5b07d631f9dd3b32be43a1c67002201a7142f930767c618c8792c9be79d70de1595193010d296d72b4f1592435fb0401', 'hex'),
        },
      ],
      tap_key_sig: undefined,
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    msg: 'A nested witness output gets a scriptSig and a witness',
    result: {
      script_sig: Buffer.from('160014fc7250a211deddc70ee5a2738de5f07817351cef', 'hex'),
      witness: [
        Buffer.from('3044022008646a7d527f5b383f759c7780c72a3f391a2c5b07d631f9dd3b32be43a1c67002201a7142f930767c618c8792c9be79d70de1595193010d296d72b4f1592435fb0401', 'hex'),
        Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
      ],
    },
  },
  a_taproot_output_is_spent_with_its_valid_key_spend_signature: {
    args: {
      redeem: undefined,
      script: Buffer.from('51206930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82', 'hex'),
      signatures: [],
      tap_key_sig: {
        is_valid: true,
        signature: Buffer.from('c0194ed8b174bb8146fb90ac2468bb368f75c37b835add25546dbc24784102edfb3354f4ed98d7416d9b38328d32b8bb840098a6a7879e76a14e1c5c61b577f0', 'hex'),
      },
      tap_leaf_witness: undefined,
      witness: undefined,
    },
    msg: 'A taproot output is spent with its valid key spend signature',
    result: {
      witness: [
        Buffer.from('c0194ed8b174bb8146fb90ac2468bb368f75c37b835add25546dbc24784102edfb3354f4ed98d7416d9b38328d32b8bb840098a6a7879e76a14e1c5c61b577f0', 'hex'),
      ],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => finalScripts(args), new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(finalScripts(args), result, 'Got expected result');

    return;
  });
});
