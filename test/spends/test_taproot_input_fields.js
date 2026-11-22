const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const taprootInputFields = require('./../../spends/taproot_input_fields');

// Test scenarios
const tests = {
  a_leaf_script_gives_its_internal_key_and_merkle_root: {
    args: {
      derivations: new Map([]),
      input: {},
      key_spend_keys: new Map([]),
      output_key: '138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d',
      supplied: {
        key_spend_sig: undefined,
        leaf_scripts: [
          {
            control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
            script: '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac',
          },
        ],
        script_signatures: [
          {
            leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
            public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
            signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
          },
        ],
        vin: 0,
      },
    },
    msg: 'A leaf script gives its internal key and merkle root',
    result: {
      derivations: [],
      internal_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
      leaf_scripts: [
        {
          control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a92',
          script: '208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8ac',
          version: 192,
        },
      ],
      root_hash: '39d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e3732',
    },
  },
  an_internal_key_that_does_not_tweak_to_the_output_is_rejected: {
    args: {
      derivations: new Map([]),
      input: {
        witness_utxo: {
          script_pub: '51203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68',
          tokens: 100000,
        },
      },
      key_spend_keys: new Map([]),
      output_key: '3a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68',
      supplied: {
        internal_key: '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
        vin: 1,
      },
    },
    err: 'ExpectedInternalKeyAndRootOfSpentTaprootOutput',
    msg: 'An internal key that does not tweak to the output is rejected',
  },
  nothing_supplied_gives_no_taproot_fields: {
    args: {
      derivations: new Map([]),
      input: {},
      key_spend_keys: new Map([]),
      output_key: undefined,
      supplied: {},
    },
    msg: 'Nothing supplied gives no taproot fields',
    result: {
      derivations: [],
      internal_key: undefined,
      leaf_scripts: [],
      root_hash: undefined,
    },
  },
  a_leaf_script_outside_the_tree_of_the_internal_key_is_rejected: {
    args: {
      derivations: new Map([]),
      input: {},
      key_spend_keys: new Map([]),
      output_key: undefined,
      supplied: {
        leaf_scripts: [
          {
            control_block: 'c0989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
            script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
          },
        ],
        vin: 1,
      },
    },
    err: 'ExpectedLeafScriptOfSpentTaprootOutput',
    msg: 'A leaf script outside the tree of the internal key is rejected',
  },
  a_key_spend_output_gets_the_internal_key_of_a_derivation_key: {
    args: {
      derivations: new Map([]),
      input: {
        bip32_derivations: [
          {
            fingerprint: 'd90c6a4f',
            leaf_hashes: [],
            path: "m/86'/0'/0'/0/0",
            public_key: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          },
        ],
        final_scriptwitness: '41abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab83',
        taproot_internal_key: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
        taproot_key_spend_sig: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
        taproot_key_spend_sig_hash_type: 131,
        unrecognized_attributes: [
          {
            type: 'f3cc',
            value: '03',
          },
        ],
        witness_utxo: {
          script_pub: '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          tokens: 200000,
        },
      },
      key_spend_keys: new Map([]),
      output_key: undefined,
      supplied: {},
    },
    msg: 'A key spend output gets the internal key of a derivation key',
    result: {
      derivations: [],
      internal_key: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
      leaf_scripts: [],
      root_hash: undefined,
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => taprootInputFields(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(taprootInputFields(args), result, 'Got expected result');

    return;
  });
});
