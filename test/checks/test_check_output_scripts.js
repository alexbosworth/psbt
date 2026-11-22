const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkOutputScripts = require('./../../checks/check_output_scripts');

// Test scenarios
const tests = {
  a_redeem_script_nesting_a_witness_script_must_be_a_program: {
    args: {
      redeem: Buffer.from('51', 'hex'),
      script: 'a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87',
      witness: Buffer.from('51', 'hex'),
    },
    err: 'ExpectedWitnessProgramForNestedRedeemScript',
    msg: 'A redeem script nesting a witness script must be a program',
  },
  a_witness_script_that_the_output_does_not_pay_to_is_rejected: {
    args: {
      redeem: undefined,
      script: '00203333333333333333333333333333333333333333333333333333333333333333',
      witness: Buffer.from('51', 'hex'),
    },
    err: 'WitnessScriptDoesNotMatchOutput',
    msg: 'A witness script that the output does not pay to is rejected',
  },
  a_redeem_script_for_an_output_that_is_not_p2sh_is_rejected: {
    args: {
      redeem: Buffer.from('51', 'hex'),
      script: '00147777777777777777777777777777777777777777',
      witness: undefined,
    },
    err: 'RedeemScriptDoesNotMatchOutput',
    msg: 'A redeem script for an output that is not P2SH is rejected',
  },
  an_output_script_without_scripts_is_accepted: {
    args: {
      redeem: undefined,
      script: '6a',
      witness: undefined,
    },
    msg: 'An output script without scripts is accepted',
    result: undefined,
  },
  an_empty_redeem_script_that_the_output_pays_to_is_accepted: {
    args: {
      redeem: Buffer.from('', 'hex'),
      script: 'a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87',
      witness: undefined,
    },
    msg: 'An empty redeem script that the output pays to is accepted',
    result: undefined,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => checkOutputScripts(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(checkOutputScripts(args), result, 'Got expected result');

    return;
  });
});
