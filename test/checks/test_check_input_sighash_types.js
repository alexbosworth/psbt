const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {checkInputSighashTypes} = require('./../../checks');

// Test scenarios
const tests = {
  a_taproot_signature_with_another_sighash_type_is_rejected: {
    args: {
      pairs: [
        {
          type: Buffer.from('01', 'hex'),
          value: Buffer.from('a0860100000000002251207777777777777777777777777777777777777777777777777777777777777777', 'hex'),
        },
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('00000000', 'hex'),
        },
        {
          type: Buffer.from('13', 'hex'),
          value: Buffer.from('9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a', 'hex'),
        },
        {
          type: Buffer.from('1466666666666666666666666666666666666666666666666666666666666666665555555555555555555555555555555555555555555555555555555555555555', 'hex'),
          value: Buffer.from('9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a02', 'hex'),
        },
      ],
    },
    err: 'UnexpectedSigHashTypeForInputSignature',
    msg: 'A taproot signature with another sighash type is rejected',
  },
  a_partial_signature_with_another_sighash_type_is_rejected: {
    args: {
      pairs: [
        {
          type: Buffer.from('03', 'hex'),
          value: Buffer.from('01000000', 'hex'),
        },
        {
          type: Buffer.from('02029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f', 'hex'),
          value: Buffer.from('3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222283', 'hex'),
        },
      ],
    },
    err: 'UnexpectedSigHashTypeForInputSignature',
    msg: 'A partial signature with another sighash type is rejected',
  },
  an_input_without_pairs_has_no_sighash_type_to_check: {
    args: {
      pairs: [],
    },
    msg: 'An input without pairs has no sighash type to check',
    result: undefined,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => checkInputSighashTypes(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    const got = checkInputSighashTypes(args);

    deepStrictEqual(got, result, 'Got expected result');

    return;
  });
});
