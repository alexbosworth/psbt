const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const paidScripts = require('./../../spends/paid_scripts');

// Test scenarios
const tests = {
  a_known_witness_script_that_the_output_pays_to_is_used: {
    args: {
      known_redeem: undefined,
      known_witness: Buffer.from('512103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d721029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f53ae', 'hex'),
      pushed: new Map([]),
      redeems: new Map([]),
      script: Buffer.from('0020cfb6f68ab7069f4b3d5ebffdbd49c5c59f6e9384046ec716e7e08267af945da8', 'hex'),
      witnesses: new Map([]),
    },
    msg: 'A known witness script that the output pays to is used',
    result: {
      redeem: undefined,
      witness: Buffer.from('512103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d721029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f53ae', 'hex'),
    },
  },
  a_known_redeem_script_that_the_output_pays_to_is_used: {
    args: {
      known_redeem: Buffer.from('512102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d721029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f52ae', 'hex'),
      known_witness: undefined,
      pushed: new Map([]),
      redeems: new Map([]),
      script: Buffer.from('a914df0f7c03bb05ede53e6294dd75d8e14c67fa6e8087', 'hex'),
      witnesses: new Map([]),
    },
    msg: 'A known redeem script that the output pays to is used',
    result: {
      redeem: Buffer.from('512102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d721029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f52ae', 'hex'),
    },
  },
  a_witness_output_without_its_script_has_no_scripts: {
    args: {
      known_redeem: undefined,
      known_witness: undefined,
      pushed: new Map([]),
      redeems: new Map([]),
      script: Buffer.from('0020e94e96819d685d34aff4dfa56d567eb1fb43e7d0fc8c2cb8fce0c6d4e71ed5ed', 'hex'),
      witnesses: new Map([]),
    },
    msg: 'A witness output without its script has no scripts',
    result: {
      redeem: undefined,
      witness: undefined,
    },
  },
  a_p2sh_output_without_its_redeem_script_has_no_redeem_script: {
    args: {
      known_redeem: undefined,
      known_witness: undefined,
      pushed: new Map([]),
      redeems: new Map([
        [
          '8bd7d7a1ff61daa038b23a5c0df21a621e641405',
          Buffer.from('0014fad65e863edbc1294c336d0d4c55d4766d7d220e', 'hex'),
        ],
      ]),
      script: Buffer.from('a914c4937d3406a8134af77e4ad3546e94c21c76e10987', 'hex'),
      witnesses: new Map([]),
    },
    msg: 'A P2SH output without its redeem script has no redeem script',
    result: {
      redeem: undefined,
    },
  },
  a_nested_witness_script_is_found_from_supplied_scripts: {
    args: {
      known_redeem: undefined,
      known_witness: undefined,
      pushed: new Map([]),
      redeems: new Map([
        [
          '66cd1994d71a01ef6fdf3377387519c3d72bf808',
          Buffer.from('002034d988f85dbdc1c8675dddee2c1f4b91df775266dba4b1ce5cbd93b9a1f3728c', 'hex'),
        ],
        [
          '9eea89f7af9c2e7173b4d17847a3b2a6ccbaa74e',
          Buffer.from('512102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d751ae', 'hex'),
        ],
      ]),
      script: Buffer.from('a91466cd1994d71a01ef6fdf3377387519c3d72bf80887', 'hex'),
      witnesses: new Map([
        [
          '34d988f85dbdc1c8675dddee2c1f4b91df775266dba4b1ce5cbd93b9a1f3728c',
          Buffer.from('5121029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc52ae', 'hex'),
        ],
      ]),
    },
    msg: 'A nested witness script is found from supplied scripts',
    result: {
      redeem: Buffer.from('002034d988f85dbdc1c8675dddee2c1f4b91df775266dba4b1ce5cbd93b9a1f3728c', 'hex'),
      witness: Buffer.from('5121029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc52ae', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(paidScripts(args), result, 'Got expected result');

    return;
  });
});
