const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const stackSignatures = require('./../../spends/stack_signatures');

// Test scenarios
const tests = {
  a_key_that_signs_twice_with_different_signatures_is_rejected: {
    args: {
      script: '5221034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa52ae',
      stack: [
        Buffer.from('', 'hex'),
        Buffer.from('304402200420e26b7b27ee48e7cbad6e1714a326c17aa03b3558732ddbc90b2be59e97470220037ee0fa94635765f83b1eb7f228f60bd317fce1d25a223244f3f4c96031413401', 'hex'),
        Buffer.from('3045022100931121421a27449d960519a58422f73021052bda12a822305c47dc329100d8540220349197823d9d810591bd77a3aaec48148f4857b14741dfd43fb96d9c173dfa3001', 'hex'),
      ],
    },
    err: 'UnexpectedDifferentSignaturesForRepeatedKey',
    msg: 'A key that signs twice with different signatures is rejected',
  },
  a_threshold_multisig_missing_a_signature_is_not_supported: {
    args: {
      script: '522102a9d8ba97b259e91f125fbb28c80e81f03f03906aef69227904c9cc2313db8b4721022cd20d6cb969057175898c0e77a51d273665b821c34d3661d8d6d61eebe64d73210253b44dc64f74c170142bc62951349b88c4e2cc35b7d9a7f4827b07e84a288e5c53ae',
      stack: [
        Buffer.from('', 'hex'),
        Buffer.from('304402203168ee20a5ed8ddaf25d17a3ec2764256846178906c9829426e17a328bfab93f0220294675cd717c5d481f80fc346063c3180275f94a1d4e93ad5405baed60b790f201', 'hex'),
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A threshold multisig missing a signature is not supported',
  },
  a_key_hash_spend_without_its_elements_is_not_supported: {
    args: {
      script: '76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac',
      stack: [],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A key hash spend without its elements is not supported',
  },
  a_key_spend_with_an_opcode_for_a_signature_is_not_supported: {
    args: {
      script: '21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac',
      stack: [
        0,
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A key spend with an opcode for a signature is not supported',
  },
  a_key_hash_spend_with_another_public_key_is_not_supported: {
    args: {
      script: '76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac',
      stack: [
        Buffer.from('3044022066c1d75b6e0d261434809067c05590f8ae101f28b59cc3eab1401a52ed16e92b0220350ee230ac43305f0281feb87487c344d9a10e58461f24d04404786384555ad701', 'hex'),
        Buffer.from('02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27', 'hex'),
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A key hash spend with another public key is not supported',
  },
  a_script_that_is_not_a_known_template_is_not_supported: {
    args: {
      script: '21032c0b7cf95324a07d05398b240174dc0c2be444d96b159aa6c7f7b1e6686809917521034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac',
      stack: [
        Buffer.from('3044022006c8501c0697f09f509d7a0f6101f7b7066b9b17348df8409b9b7bf6edbab410022021b5c21fd67aa177293fe68cf2eaaa108f6effb0ab8bc220dcd96822f2d5e43801', 'hex'),
      ],
    },
    err: 'UnsupportedTransactionSpendType',
    msg: 'A script that is not a known template is not supported',
  },
  a_key_spend_gives_the_signature_of_the_key: {
    args: {
      script: '21034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aaac',
      stack: [
        Buffer.from('3044022030e93ccea6cac2ab29974f21d67bfa4004d538c790dcd39ad56d95bab60d596a02201b32770af0d1b084c3cc995edf835af89c4f9145c6e8a90d1939378e4c3ef3c101', 'hex'),
      ],
    },
    msg: 'A key spend gives the signature of the key',
    result: {
      signatures: [
        {
          hash_type: 1,
          public_key: '034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa',
          signature: '3044022030e93ccea6cac2ab29974f21d67bfa4004d538c790dcd39ad56d95bab60d596a02201b32770af0d1b084c3cc995edf835af89c4f9145c6e8a90d1939378e4c3ef3c101',
        },
      ],
    },
  },
  a_threshold_multisig_gives_its_signatures_unmatched: {
    args: {
      script: '512102ebaf166535db620e71b4f43a6154f74e35553539bfee8ceb4754863e4ffad80a210276e6e038a6baf9f71acb56ca1494486aa91872790486f62f947b5a02580af1a052ae',
      stack: [
        0,
        Buffer.from('3045022100faaf93d1656de0a8e756474b4f269d7d2543df13f79a8d963de7c54fb1a7cf8b022059fdff064997ad8de225cadb03d270510d769879481873b9e66c831121529e5101', 'hex'),
      ],
    },
    msg: 'A threshold multisig gives its signatures unmatched',
    result: {
      signatures: [],
      unmatched: [
        '3045022100faaf93d1656de0a8e756474b4f269d7d2543df13f79a8d963de7c54fb1a7cf8b022059fdff064997ad8de225cadb03d270510d769879481873b9e66c831121529e5101',
      ],
    },
  },
  a_key_hash_spend_gives_the_signature_of_its_key: {
    args: {
      script: '76a914ca6ee81f8110eac35eae23accb6d676284f9027d88ac',
      stack: [
        Buffer.from('30440220171fac3e95f5f2c98ae8c5115d71cf283683a68b23c418429e142f7dd478cc410220166d5f9e8a5a88ad154827072c38053155ce821e6f772ab0eb7c114a40512b6c01', 'hex'),
        Buffer.from('026aeb31fdbb5c3a4511611dca0bdb5545b1828edc40344af2d8c8e26190313a71', 'hex'),
      ],
    },
    msg: 'A key hash spend gives the signature of its key',
    result: {
      signatures: [
        {
          hash_type: 1,
          public_key: '026aeb31fdbb5c3a4511611dca0bdb5545b1828edc40344af2d8c8e26190313a71',
          signature: '30440220171fac3e95f5f2c98ae8c5115d71cf283683a68b23c418429e142f7dd478cc410220166d5f9e8a5a88ad154827072c38053155ce821e6f772ab0eb7c114a40512b6c01',
        },
      ],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => stackSignatures(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(stackSignatures(args), result, 'Got expected result');

    return;
  });
});
