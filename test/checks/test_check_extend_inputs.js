const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkExtendInputs = require('./../../checks/check_extend_inputs');

// Test scenarios
const tests = {
  legacy_and_witness_input_metadata_is_accepted: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              path: "m/0'/0/0",
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
          ],
          final_scriptsig: '00',
          non_witness_utxo: '010000000101010101010101010101010101010101010101010101010101010101010101010000000000ffffffff01a08601000000000017a9140591c3e786cce934d5294082533b3165cb9297c58700000000',
          partial_sig: [
            {
              hash_type: 1,
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
            },
          ],
          redeem_script: '0020e0ba5e24cac5375c5cdf78c6c3f39721f36f3ac64d480314c573285cc8baffa3',
          sighash_type: 1,
          witness_script: '5121029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f51ae',
          witness_utxo: {
            script_pub: 'a9140591c3e786cce934d5294082533b3165cb9297c587',
            tokens: 100000,
          },
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    msg: 'Legacy and witness input metadata is accepted',
    result: undefined,
  },
  taproot_input_metadata_is_accepted: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              leaf_hashes: [
                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
              ],
              path: "m/0'/0/1",
              public_key: '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
          ],
          sighash_type: 1,
          taproot_key_spend_sig: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb01',
          witness_utxo: {
            script_pub: '51207777777777777777777777777777777777777777777777777777777777777777',
            tokens: 100000,
          },
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    msg: 'Taproot input metadata is accepted',
    result: undefined,
  },
  an_input_with_only_a_sighash_type_is_accepted: {
    args: {
      inputs: [
        {
          sighash_type: 2,
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    msg: 'An input with only a sighash type is accepted',
    result: undefined,
  },
  inputs_without_metadata_for_each_input_are_rejected: {
    args: {
      inputs: [],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedMetadataForEachInputToExtendPsbt',
    msg: 'Inputs without metadata for each input are rejected',
  },
  input_metadata_that_is_not_an_object_is_rejected: {
    args: {
      inputs: [
        'abc',
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedMetadataObjectForInputToExtendPsbt',
    msg: 'Input metadata that is not an object is rejected',
  },
  a_sighash_type_that_is_not_an_integer_is_rejected: {
    args: {
      inputs: [
        {
          sighash_type: 1.5,
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedUnsignedIntegerSigHashTypeToExtendPsbt',
    msg: 'A sighash type that is not an integer is rejected',
  },
  a_redeem_script_that_is_not_hex_is_rejected: {
    args: {
      inputs: [
        {
          redeem_script: '51zz',
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedHexValueToExtendPsbt',
    msg: 'A redeem script that is not hex is rejected',
  },
  a_sighash_type_above_the_largest_32_bit_number_is_rejected: {
    args: {
      inputs: [
        {
          sighash_type: 4294967296,
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedUnsignedIntegerSigHashTypeToExtendPsbt',
    msg: 'A sighash type above the largest 32 bit number is rejected',
  },
  a_missing_derivation_is_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            null,
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedBip32DerivationToExtendPsbt',
    msg: 'A missing derivation is rejected',
  },
  a_witness_utxo_script_that_is_not_hex_is_rejected: {
    args: {
      inputs: [
        {
          witness_utxo: {
            script_pub: '5',
            tokens: 1,
          },
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedHexScriptPubForWitnessUtxoToExtendPsbt',
    msg: 'A witness UTXO script that is not hex is rejected',
  },
  witness_utxo_tokens_that_are_not_a_number_are_rejected: {
    args: {
      inputs: [
        {
          witness_utxo: {
            script_pub: '51',
            tokens: true,
          },
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedNonNegativeTokensForWitnessUtxoToExtendPsbt',
    msg: 'Witness UTXO tokens that are not a number are rejected',
  },
  a_partial_signature_that_is_not_hex_is_rejected: {
    args: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 1,
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
              signature: 'zz',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedSignatureForPartialSignature',
    msg: 'A partial signature that is not hex is rejected',
  },
  a_derivation_with_an_invalid_path_is_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              path: 'm/1.5',
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedValidPathForBip32Derivation',
    msg: 'A derivation with an invalid path is rejected',
  },
  derivations_that_are_not_an_array_are_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/0",
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedArrayOfBip32DerivationsToExtendPsbt',
    msg: 'Derivations that are not an array are rejected',
  },
  a_derivation_with_a_short_fingerprint_is_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a',
              path: "m/0'/0/0",
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedFingerprintForBip32Derivation',
    msg: 'A derivation with a short fingerprint is rejected',
  },
  a_derivation_with_a_key_of_the_wrong_length_is_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              path: "m/0'/0/0",
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f00',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedPublicKeyForBip32Derivation',
    msg: 'A derivation with a key of the wrong length is rejected',
  },
  leaf_hashes_for_a_derivation_that_is_not_taproot_are_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              leaf_hashes: [],
              path: "m/0'/0/0",
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedLeafHashesForTaprootBip32Derivation',
    msg: 'Leaf hashes for a derivation that is not taproot are rejected',
  },
  a_taproot_derivation_with_a_leaf_hash_that_is_too_short_is_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              leaf_hashes: [
                'cc',
              ],
              path: "m/0'/0/0",
              public_key: '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedLeafHashesForTaprootBip32Derivation',
    msg: 'A taproot derivation with a leaf hash that is too short is rejected',
  },
  a_partial_signature_with_a_key_that_is_not_hex_is_rejected: {
    args: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 1,
              public_key: 'zz',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedPublicKeyForPartialSignature',
    msg: 'A partial signature with a key that is not hex is rejected',
  },
  partial_signatures_that_are_not_an_array_are_rejected: {
    args: {
      inputs: [
        {
          partial_sig: {
            hash_type: 1,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
          },
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedArrayOfPartialSignaturesToExtendPsbt',
    msg: 'Partial signatures that are not an array are rejected',
  },
  a_partial_signature_that_is_too_long_is_rejected: {
    args: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 1,
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c00',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedSignatureForPartialSignature',
    msg: 'A partial signature that is too long is rejected',
  },
  a_hash_type_above_one_byte_is_rejected: {
    args: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 257,
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedHashTypeByteForPartialSignature',
    msg: 'A hash type above one byte is rejected',
  },
  a_hash_type_that_is_not_an_integer_is_rejected: {
    args: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 1.5,
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'ExpectedHashTypeByteForPartialSignature',
    msg: 'A hash type that is not an integer is rejected',
  },
  the_same_derivation_key_twice_is_rejected: {
    args: {
      inputs: [
        {
          bip32_derivations: [
            {
              fingerprint: 'd90c6a4f',
              path: "m/0'/0/0",
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
            {
              fingerprint: 'd90c6a4f',
              path: "m/0'/0/0",
              public_key: '029583BF39AE0A609747AD199ADDD634FA6108559D6C5CD39B4C2183F1AB96E07F',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'UnexpectedDuplicateBip32DerivationToExtendPsbt',
    msg: 'The same derivation key twice is rejected',
  },
  two_partial_signatures_for_the_same_key_are_rejected: {
    args: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 1,
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
            },
            {
              hash_type: 1,
              public_key: '029583BF39AE0A609747AD199ADDD634FA6108559D6C5CD39B4C2183F1AB96E07F',
              signature: '6f14e6a6f550303f483cc6afa8eb1b3a3403ae776704787edb37290e9f120b6d21711c508e8bb80135460407949b01b2194ef57a3fe2ae4c15207d8db085e60c',
            },
          ],
        },
      ],
      transaction: {
        inputs: [
          {
            id: '74994ab041c466253cd01405242f635484c5403712a15d21bfaf31d270bc61a7',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a01aa',
            tokens: 0,
          },
        ],
        version: 2,
      },
    },
    err: 'UnexpectedDuplicatePartialSignatureToExtendPsbt',
    msg: 'Two partial signatures for the same key are rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => checkExtendInputs(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(checkExtendInputs(args), result, 'Got expected result');

    return;
  });
});
