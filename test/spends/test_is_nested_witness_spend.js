const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const isNestedWitnessSpend = require('./../../spends/is_nested_witness_spend');

// Test scenarios
const tests = {
  a_pushed_witness_program_is_a_nested_witness_spend: {
    args: {
      script: '160014fad65e863edbc1294c336d0d4c55d4766d7d220e',
      spent: Buffer.from('a9148bd7d7a1ff61daa038b23a5c0df21a621e64140587', 'hex'),
    },
    msg: 'A pushed witness program is a nested witness spend',
    result: true,
  },
  a_scriptsig_that_is_not_a_push_is_not_a_nested_witness_spend: {
    args: {
      script: '4c',
      spent: Buffer.from('a91488b20ba8eea258f8f386a60c41cdf8db39c88b4487', 'hex'),
    },
    msg: 'A scriptSig that is not a push is not a nested witness spend',
    result: false,
  },
  a_pushed_script_that_is_not_a_witness_program_is_not_a_nested_spend: {
    args: {
      script: '4c2252205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a',
      spent: Buffer.from('a91488b20ba8eea258f8f386a60c41cdf8db39c88b4487', 'hex'),
    },
    msg: 'A pushed script that is not a witness program is not a nested spend',
    result: false,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(isNestedWitnessSpend(args), result, 'Got expected result');

    return;
  });
});
