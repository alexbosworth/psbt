const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const satisfyingStack = require('./../../spends/satisfying_stack');

// Test scenarios
const tests = {
  a_multisig_without_enough_signatures_is_rejected: {
    args: {
      script: Buffer.from('5221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f', 'hex'),
          signature: Buffer.from('3044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01', 'hex'),
        },
      ],
    },
    err: 'ExpectedAdditionalSignatures',
    msg: 'A multisig without enough signatures is rejected',
  },
  an_invalid_signature_of_the_key_hash_key_is_rejected: {
    args: {
      script: Buffer.from('76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac', 'hex'),
      signatures: [
        {
          is_valid: false,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
      ],
    },
    err: 'ExpectedValidSignatureForPaidPublicKey',
    msg: 'An invalid signature of the key hash key is rejected',
  },
  an_invalid_signature_of_the_paid_key_is_rejected: {
    args: {
      script: Buffer.from('21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac', 'hex'),
      signatures: [
        {
          is_valid: false,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
      ],
    },
    err: 'ExpectedValidSignatureForPaidPublicKey',
    msg: 'An invalid signature of the paid key is rejected',
  },
  a_key_hash_output_without_a_signature_is_rejected: {
    args: {
      script: Buffer.from('76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac', 'hex'),
      signatures: [],
    },
    err: 'ExpectedSignatureForPaidPublicKey',
    msg: 'A key hash output without a signature is rejected',
  },
  a_key_output_without_a_signature_is_rejected: {
    args: {
      script: Buffer.from('21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac', 'hex'),
      signatures: [],
    },
    err: 'ExpectedSignatureForPaidPublicKey',
    msg: 'A key output without a signature is rejected',
  },
  a_script_that_pays_to_no_keys_is_not_supported: {
    args: {
      script: Buffer.from('76a820c099ecdd8375ae8bb70a1ec538a96de324d9595a6c40fcaa17ce4134358f8d338763752103aeb38d95211f19bc2dafcd4fa6ca587b2d03740584e9621bc58621b6238eac396702c901b17576a914ce1fd7c23be24cab701c6422e4950498251a7be78868ac', 'hex'),
      signatures: [],
    },
    err: 'UnsupportedScriptTypeToFinalize',
    msg: 'A script that pays to no keys is not supported',
  },
  a_multisig_is_satisfied_with_its_signatures_in_key_order: {
    args: {
      script: Buffer.from('5221034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa52ae', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('304402200420e26b7b27ee48e7cbad6e1714a326c17aa03b3558732ddbc90b2be59e97470220037ee0fa94635765f83b1eb7f228f60bd317fce1d25a223244f3f4c96031413401', 'hex'),
        },
      ],
    },
    msg: 'A multisig is satisfied with its signatures in key order',
    result: {
      stack: [
        Buffer.from('', 'hex'),
        Buffer.from('304402200420e26b7b27ee48e7cbad6e1714a326c17aa03b3558732ddbc90b2be59e97470220037ee0fa94635765f83b1eb7f228f60bd317fce1d25a223244f3f4c96031413401', 'hex'),
        Buffer.from('304402200420e26b7b27ee48e7cbad6e1714a326c17aa03b3558732ddbc90b2be59e97470220037ee0fa94635765f83b1eb7f228f60bd317fce1d25a223244f3f4c96031413401', 'hex'),
      ],
    },
  },
  an_invalid_multisig_signature_is_rejected: {
    args: {
      script: Buffer.from('5221034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa2102466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f2721023c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b153ae', 'hex'),
      signatures: [
        {
          is_valid: false,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
        },
        {
          is_valid: true,
          public_key: Buffer.from('02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27', 'hex'),
          signature: Buffer.from('30440220599b3b045d6cbb2c222548e1839b487b7d82496482f8d458867128fca95cbf9b02201de5d34fd7cccea8f593740d5060c4cd0268124acc1751c272f3da30b156977f01', 'hex'),
        },
      ],
    },
    err: 'ExpectedValidSignatureForPaidPublicKey',
    msg: 'An invalid multisig signature is rejected',
  },
  a_key_output_is_satisfied_with_the_signature_of_the_key: {
    args: {
      script: Buffer.from('21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa', 'hex'),
          signature: Buffer.from('304402201df7fe4aeb80d0ff81921f2dc47d20129ad89ff0524b59ccead9239b20d45bfa02200c9c57f249caf928c3b7c5ac349c8e50134bac2df8790a75b268a6cae6523fe301', 'hex'),
        },
      ],
    },
    msg: 'A key output is satisfied with the signature of the key',
    result: {
      stack: [
        Buffer.from('304402201df7fe4aeb80d0ff81921f2dc47d20129ad89ff0524b59ccead9239b20d45bfa02200c9c57f249caf928c3b7c5ac349c8e50134bac2df8790a75b268a6cae6523fe301', 'hex'),
      ],
    },
  },
  a_key_hash_output_is_satisfied_with_a_signature_and_its_key: {
    args: {
      script: Buffer.from('76a914751e76e8199196d454941c45d1b3a323f1433bd688ac', 'hex'),
      signatures: [
        {
          is_valid: true,
          public_key: Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
          signature: Buffer.from('304402203ad19b133383ff63350387e48a52f6db50dc2a33dfa1066d3055fb41e76a9b0502204f89cb4fb348b12574d6542895e01592586a125eb5f3854247b544f2e94b294b01', 'hex'),
        },
      ],
    },
    msg: 'A key hash output is satisfied with a signature and its key',
    result: {
      stack: [
        Buffer.from('304402203ad19b133383ff63350387e48a52f6db50dc2a33dfa1066d3055fb41e76a9b0502204f89cb4fb348b12574d6542895e01592586a125eb5f3854247b544f2e94b294b01', 'hex'),
        Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
      ],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => satisfyingStack(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(satisfyingStack(args), result, 'Got expected result');

    return;
  });
});
