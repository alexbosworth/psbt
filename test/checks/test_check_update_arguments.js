const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkUpdateArguments = require('./../../checks/check_update_arguments');

// Test scenarios
const tests = {
  signatures_and_a_taproot_input_are_accepted: {
    args: {
      transaction: {
        inputs: [
          {
            id: 'b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: 'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '00147777777777777777777777777777777777777777',
            tokens: 50000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff01007b0200000002b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b10000000000ffffffffb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b20000000000ffffffff0150c30000000000001600147777777777777777777777777777777777777777000000000001011fa0860100000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0000',
        signatures: [
          {
            hash_type: 1,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '3044022074b63c05f1b24cd5fed493f4a9951e27546e967c4103eb6b66ad6fb5881d57a002206d4dbdaf4f5f6fa76248c43627121ffcc9642ca150e0557d08ed67b90b21010201',
            vin: 0,
          },
        ],
        taproot_inputs: [
          {
            key_spend_sig: '9a2e1dfbff23e02715d58c62d9b67764c3456284e8725125f76f761bbb1e335623824e100fd7849791f2264a89bd981f02c7d5a29155477b3a64e9c8aa874178',
            vin: 1,
          },
        ],
      },
    },
    msg: 'Signatures and a taproot input are accepted',
    result: undefined,
  },
  an_additional_attribute_and_a_sighash_are_accepted: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        additional_attributes: [
          {
            type: '02029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            value: '3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222283',
            vin: 0,
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba2202029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f473044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201010304010000000000',
        sighashes: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
            sighash: 131,
            vout: 0,
          },
        ],
      },
    },
    msg: 'An additional attribute and a sighash are accepted',
    result: undefined,
  },
  a_preimage_and_empty_lists_are_accepted: {
    args: {
      transaction: {
        inputs: [
          {
            id: 'f18964b0a2013d08e25ecd31d96819b4787fc026cdec4ec0e0aaa54128dfedd4',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '0014418b70ff4870cfbb77ee3709dc469043cee59a28',
            tokens: 99000,
          },
        ],
        version: 2,
      },
      update: {
        preimages: [
          {
            hash_function: 'sha256',
            preimage: '489a97e1407ad7b7375c958b3b4d825c410ebd1a82927f7a5f0c9a95a86036e7',
            vin: 0,
          },
        ],
        psbt: '70736274ff0100520200000001d4eddf2841a5aae0c04eeccd26c07f78b41968d931cd5ee2083d01a2b06489f10000000000ffffffff01b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a2800000000000000',
        redeem_scripts: [],
        signatures: [],
        taproot_inputs: [
          {
            key_spend_sig: undefined,
            leaf_scripts: [
              {
                control_block: 'c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07cfd2b8fd1d878aef23d031aceeb6e58a5218580466f9448644fc3c093a03d58',
                script: '82012088a82001568172a74d6a60f46e0a191cbbbcea343628188d242ed25f59f1bbc25b6cd488205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac',
              },
            ],
            script_signatures: [
              {
                leaf_hash: '3dc8c733a375ec773c648e413df1462bb41529a50b08ed5a4bfb27f11b6dcbca',
                public_key: '5a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56',
                signature: 'ac635cc0fdbe10126196bf1797bf6805d9d558a7cf8a42b7ff49d4745897834d77644de6686df98326e5c1589c6942037654c153ad0561c00db30dd479c0f2d2',
              },
            ],
            vin: 0,
          },
        ],
        transactions: [
          '020000000102020202020202020202020202020202020202020202020202020202020202020000000000ffffffff01a086010000000000225120c1aee30139b7e3f8ae3b85e1badbc855b0084f0e560856a953efc1e24fa7aec500000000',
        ],
        witness_scripts: [],
      },
    },
    msg: 'A preimage and empty lists are accepted',
    result: undefined,
  },
  derivations_redeem_scripts_and_witness_scripts_are_accepted: {
    args: {
      transaction: {
        inputs: [
          {
            id: '8fc14871ad98c7fc95c92e48059e0a013c833b3a4954e3c17b91d69bc5c83f6b',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: 'a91466cd1994d71a01ef6fdf3377387519c3d72bf80887',
            tokens: 1000,
          },
          {
            script: '002034d988f85dbdc1c8675dddee2c1f4b91df775266dba4b1ce5cbd93b9a1f3728c',
            tokens: 2000,
          },
          {
            script: 'a9149eea89f7af9c2e7173b4d17847a3b2a6ccbaa74e87',
            tokens: 3000,
          },
        ],
        version: 2,
      },
      update: {
        bip32_derivations: [
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/1",
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/2",
            public_key: '03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          },
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/3",
            public_key: '02dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7',
          },
        ],
        psbt: '70736274ff01009e02000000016b3fc8c59bd6917bc1e354493a3b833c010a9e05482ec995fcc798ad7148c18f0000000000ffffffff03e80300000000000017a91466cd1994d71a01ef6fdf3377387519c3d72bf80887d00700000000000022002034d988f85dbdc1c8675dddee2c1f4b91df775266dba4b1ce5cbd93b9a1f3728cb80b00000000000017a9149eea89f7af9c2e7173b4d17847a3b2a6ccbaa74e87000000000000000000',
        redeem_scripts: [
          '002034d988f85dbdc1c8675dddee2c1f4b91df775266dba4b1ce5cbd93b9a1f3728c',
          '512102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d751ae',
        ],
        witness_scripts: [
          '5121029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc52ae',
        ],
      },
    },
    msg: 'Derivations, redeem scripts and witness scripts are accepted',
    result: undefined,
  },
  changing_the_unsigned_transaction_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '49b71db4906d68d8c0c428f64200f183faccfd90123c7bb9d9b294b3a4b87462',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '00147777777777777777777777777777777777777777',
            tokens: 50000,
          },
        ],
        version: 2,
      },
      update: {
        additional_attributes: [
          {
            type: '00',
            value: '0200000001abababababababababababababababababababababababababababababababab070000000000000000010100000000000000016a00000000',
          },
        ],
        psbt: '70736274ff01005202000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c3000000000000160014777777777777777777777777777777777777777700000000000100520200000001e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e30000000000ffffffff01a086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000000001011fa086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000',
      },
    },
    err: 'UnexpectedUnsignedTransactionAttributeToUpdatePsbt',
    msg: 'Changing the unsigned transaction is rejected',
  },
  an_attribute_for_an_output_that_does_not_exist_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        additional_attributes: [
          {
            type: 'f0',
            value: '00',
            vout: 1,
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedOutputIndexForAdditionalAttribute',
    msg: 'An attribute for an output that does not exist is rejected',
  },
  a_taproot_root_hash_that_is_not_32_bytes_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            root_hash: '00',
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedRootHashForTaprootInput',
    msg: 'A taproot root hash that is not 32 bytes is rejected',
  },
  a_taproot_internal_key_that_is_not_x_only_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            internal_key: '02989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f',
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedXOnlyInternalKeyForTaprootInput',
    msg: 'A taproot internal key that is not x only is rejected',
  },
  two_signatures_for_the_same_key_on_an_input_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '49b71db4906d68d8c0c428f64200f183faccfd90123c7bb9d9b294b3a4b87462',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '00147777777777777777777777777777777777777777',
            tokens: 50000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff01005202000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c3000000000000160014777777777777777777777777777777777777777700000000000100520200000001e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e30000000000ffffffff01a086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000000001011fa086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000',
        signatures: [
          {
            public_key: '034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa',
            signature: '3045022100f3231e5f01705f85e009a13399e336dc33a147b8f28b6310096361e2807279cc022037498fb8cf3e35642d52d37105ec010ec8bc6fb7ee3526d0f2b08f7811933ffe01',
            vin: 0,
          },
          {
            public_key: '034F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA',
            signature: '3045022100f3231e5f01705f85e009a13399e336dc33a147b8f28b6310096361e2807279cc022037498fb8cf3e35642d52d37105ec010ec8bc6fb7ee3526d0f2b08f7811933ffe01',
            vin: 0,
          },
        ],
      },
    },
    err: 'UnexpectedDuplicateSignatureToUpdatePsbt',
    msg: 'Two signatures for the same key on an input are rejected',
  },
  a_list_of_values_that_is_not_an_array_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        redeem_scripts: 'ab',
      },
    },
    err: 'ExpectedArrayOfValuesToUpdatePsbt',
    msg: 'A list of values that is not an array is rejected',
  },
  a_transaction_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        transactions: [
          'abcd1',
        ],
      },
    },
    err: 'ExpectedHexTransactionToUpdatePsbt',
    msg: 'A transaction that is not hex is rejected',
  },
  a_redeem_script_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        redeem_scripts: [
          'abcd1',
        ],
      },
    },
    err: 'ExpectedHexRedeemScriptToUpdatePsbt',
    msg: 'A redeem script that is not hex is rejected',
  },
  a_witness_script_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        witness_scripts: [
          'abcd1',
        ],
      },
    },
    err: 'ExpectedHexWitnessScriptToUpdatePsbt',
    msg: 'A witness script that is not hex is rejected',
  },
  a_sighash_with_a_transaction_id_that_is_not_valid_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        sighashes: [
          {
            id: 'abcd',
            sighash: 1,
            vout: 0,
          },
        ],
      },
    },
    err: 'ExpectedOutpointForSigHashToUpdatePsbt',
    msg: 'A sighash with a transaction id that is not valid is rejected',
  },
  a_key_spend_signature_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        taproot_inputs: [
          {
            key_spend_sig: 'abcd1',
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedHexKeySpendSignatureForTaprootInput',
    msg: 'A key spend signature that is not hex is rejected',
  },
  an_attribute_type_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        additional_attributes: [
          {
            type: 'abcd1',
            value: '00',
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedHexKeyAndValueForAdditionalAttribute',
    msg: 'An attribute type that is not hex is rejected',
  },
  an_attribute_for_a_negative_input_index_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        additional_attributes: [
          {
            type: 'f0',
            value: '00',
            vin: -1,
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedInputIndexForAdditionalAttribute',
    msg: 'An attribute for a negative input index is rejected',
  },
  an_attribute_for_both_an_input_and_an_output_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        additional_attributes: [
          {
            type: 'f0',
            value: '00',
            vin: 0,
            vout: 0,
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedInputOrOutputIndexForAdditionalAttribute',
    msg: 'An attribute for both an input and an output is rejected',
  },
  a_sighash_for_an_outpoint_that_is_not_spent_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        sighashes: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
            sighash: 1,
            vout: 1,
          },
        ],
      },
    },
    err: 'ExpectedSpentOutpointForSigHashToUpdatePsbt',
    msg: 'A sighash for an outpoint that is not spent is rejected',
  },
  a_sighash_that_is_not_an_integer_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        sighashes: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
            sighash: 1.9,
            vout: 0,
          },
        ],
      },
    },
    err: 'ExpectedUnsignedIntegerSigHashToUpdatePsbt',
    msg: 'A sighash that is not an integer is rejected',
  },
  a_signature_that_cannot_be_decoded_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        signatures: [
          {
            hash_type: 1,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '0001',
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedValidSignatureToUpdatePsbt',
    msg: 'A signature that cannot be decoded is rejected',
  },
  a_derivation_fingerprint_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        bip32_derivations: [
          {
            fingerprint: 'abcd1',
            path: 'm/0',
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedFingerprintForBip32Derivation',
    msg: 'A derivation fingerprint that is not hex is rejected',
  },
  a_derivation_with_an_invalid_path_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        bip32_derivations: [
          {
            fingerprint: 'd90c6a4f',
            path: 'm/1.5',
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedValidPathForBip32Derivation',
    msg: 'A derivation with an invalid path is rejected',
  },
  a_derivation_key_of_the_wrong_length_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        bip32_derivations: [
          {
            fingerprint: 'd90c6a4f',
            path: 'm/0',
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07fzz',
          },
        ],
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
      },
    },
    err: 'ExpectedHexPublicKeyForBip32Derivation',
    msg: 'A derivation key of the wrong length is rejected',
  },
  a_taproot_input_for_a_missing_input_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        taproot_inputs: [
          {
            key_spend_sig: '00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
            vin: 2,
          },
        ],
      },
    },
    err: 'ExpectedInputIndexForTaprootInputToUpdatePsbt',
    msg: 'A taproot input for a missing input is rejected',
  },
  a_signature_public_key_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        signatures: [
          {
            hash_type: 1,
            public_key: 'abcd1',
            signature: '3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201',
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedHexPublicKeyForSignatureToUpdatePsbt',
    msg: 'A signature public key that is not hex is rejected',
  },
  two_taproot_inputs_for_the_same_input_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '1111111111111111111111111111111111111111111111111111111111111111',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '6a',
            tokens: 1000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000000000',
        taproot_inputs: [
          {
            key_spend_sig: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            vin: 0,
          },
          {
            key_spend_sig: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            vin: 0,
          },
        ],
      },
    },
    err: 'UnexpectedDuplicateTaprootInputToUpdatePsbt',
    msg: 'Two taproot inputs for the same input are rejected',
  },
  a_hash_type_that_differs_from_the_signature_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        signatures: [
          {
            hash_type: 2,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201',
            vin: 0,
          },
        ],
      },
    },
    err: 'UnexpectedHashTypeForSignatureToUpdatePsbt',
    msg: 'A hash type that differs from the signature is rejected',
  },
  a_signature_for_a_missing_input_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        signatures: [
          {
            hash_type: 1,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201',
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedInputIndexForSignatureToUpdatePsbt',
    msg: 'A signature for a missing input is rejected',
  },
  a_signature_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        signatures: [
          {
            hash_type: 1,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201zz',
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedHexSignatureToUpdatePsbt',
    msg: 'A signature that is not hex is rejected',
  },
  a_hash_type_that_is_not_an_integer_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '514abe1eec6e3d17e1e487a62c2c55c9210e18724095450b7d64a48014b18987',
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
      update: {
        psbt: '70736274ff01003f02000000018789b11480a4647d0b45954072180e21c9552c2ca687e4e1173d6eec1ebe4a510000000000ffffffff010000000000000000036a01aa000000000001011fe8030000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba0000',
        signatures: [
          {
            hash_type: 1.9,
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            signature: '3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201',
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedUnsignedIntegerHashTypeForSignature',
    msg: 'A hash type that is not an integer is rejected',
  },
  two_sighashes_for_the_same_outpoint_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '49b71db4906d68d8c0c428f64200f183faccfd90123c7bb9d9b294b3a4b87462',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '00147777777777777777777777777777777777777777',
            tokens: 50000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff01005202000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c3000000000000160014777777777777777777777777777777777777777700000000000100520200000001e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e30000000000ffffffff01a086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000000001011fa086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000',
        sighashes: [
          {
            id: '49b71db4906d68d8c0c428f64200f183faccfd90123c7bb9d9b294b3a4b87462',
            sighash: 1,
            vout: 0,
          },
          {
            id: '49B71DB4906D68D8C0C428F64200F183FACCFD90123C7BB9D9B294B3A4B87462',
            sighash: 2,
            vout: 0,
          },
        ],
      },
    },
    err: 'UnexpectedDuplicateSigHashToUpdatePsbt',
    msg: 'Two sighashes for the same outpoint are rejected',
  },
  two_derivations_for_the_same_key_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '49b71db4906d68d8c0c428f64200f183faccfd90123c7bb9d9b294b3a4b87462',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '00147777777777777777777777777777777777777777',
            tokens: 50000,
          },
        ],
        version: 2,
      },
      update: {
        bip32_derivations: [
          {
            fingerprint: '00000001',
            path: "m/0'/1",
            public_key: '034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa',
          },
          {
            fingerprint: '00000002',
            path: "m/0'/2",
            public_key: '034F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA',
          },
        ],
        psbt: '70736274ff01005202000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c3000000000000160014777777777777777777777777777777777777777700000000000100520200000001e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e30000000000ffffffff01a086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000000001011fa086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef0000',
      },
    },
    err: 'UnexpectedDuplicateBip32DerivationToUpdatePsbt',
    msg: 'Two derivations for the same key are rejected',
  },
  a_preimage_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        preimages: [
          {
            hash_function: 'sha256',
            preimage: 'xyz',
            vin: 0,
          },
        ],
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
      },
    },
    err: 'ExpectedHexPreimageToUpdatePsbt',
    msg: 'A preimage that is not hex is rejected',
  },
  a_preimage_with_an_unknown_hash_function_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        preimages: [
          {
            hash_function: 'md5',
            preimage: '707265696d616765',
            vin: 0,
          },
        ],
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
      },
    },
    err: 'ExpectedKnownHashFunctionForPreimageToUpdatePsbt',
    msg: 'A preimage with an unknown hash function is rejected',
  },
  a_preimage_for_a_missing_input_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        preimages: [
          {
            hash_function: 'sha256',
            preimage: '707265696d616765',
            vin: 9,
          },
        ],
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
      },
    },
    err: 'ExpectedInputIndexForPreimageToUpdatePsbt',
    msg: 'A preimage for a missing input is rejected',
  },
  a_leaf_script_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            leaf_scripts: [
              {
                control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
                script: 'zz',
              },
            ],
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedHexScriptForTaprootLeafScript',
    msg: 'A leaf script that is not hex is rejected',
  },
  leaf_scripts_that_are_not_an_array_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            leaf_scripts: {
              control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
              script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
            },
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedArrayOfLeafScriptsForTaprootInput',
    msg: 'Leaf scripts that are not an array are rejected',
  },
  a_control_block_of_an_invalid_length_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            leaf_scripts: [
              {
                control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d6',
                script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
              },
            ],
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedControlBlockForTaprootLeafScript',
    msg: 'A control block of an invalid length is rejected',
  },
  a_control_block_shorter_than_its_base_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            leaf_scripts: [
              {
                control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f',
                script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
              },
            ],
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedControlBlockForTaprootLeafScript',
    msg: 'A control block shorter than a version and key is rejected',
  },
  a_control_block_over_128_hashes_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            leaf_scripts: [
              {
                control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111',
                script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
              },
            ],
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedControlBlockForTaprootLeafScript',
    msg: 'A control block with more than 128 path hashes is rejected',
  },
  a_script_signature_that_is_not_hex_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '421faeec23488d6a92f5d0e317f0af4f8a2f4f50bcb4386431319f3990cef583',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '0014418b70ff4870cfbb77ee3709dc469043cee59a28',
            tokens: 99000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff010052020000000183f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f420000000000ffffffff01b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28000000000001012ba086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d4215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a9223208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc04215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d769205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc001172050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac001182039d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e37320000',
        taproot_inputs: [
          {
            script_signatures: [
              {
                leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
                public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
                signature: 'zz',
              },
            ],
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedHexSignatureForTaprootScriptSignature',
    msg: 'A script signature that is not hex is rejected',
  },
  a_script_signature_without_a_leaf_hash_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '421faeec23488d6a92f5d0e317f0af4f8a2f4f50bcb4386431319f3990cef583',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '0014418b70ff4870cfbb77ee3709dc469043cee59a28',
            tokens: 99000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff010052020000000183f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f420000000000ffffffff01b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28000000000001012ba086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d4215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a9223208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc04215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d769205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc001172050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac001182039d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e37320000',
        taproot_inputs: [
          {
            script_signatures: [
              {
                leaf_hash: '00',
                public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
                signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
              },
            ],
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedLeafHashForTaprootScriptSignature',
    msg: 'A script signature without a leaf hash is rejected',
  },
  script_signatures_that_are_not_an_array_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '421faeec23488d6a92f5d0e317f0af4f8a2f4f50bcb4386431319f3990cef583',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '0014418b70ff4870cfbb77ee3709dc469043cee59a28',
            tokens: 99000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff010052020000000183f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f420000000000ffffffff01b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28000000000001012ba086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d4215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a9223208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc04215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d769205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc001172050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac001182039d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e37320000',
        taproot_inputs: [
          {
            script_signatures: {
              leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
              public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
              signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
            },
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedArrayOfScriptSignaturesForTaprootInput',
    msg: 'Script signatures that are not an array are rejected',
  },
  a_script_signature_key_that_is_not_x_only_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '421faeec23488d6a92f5d0e317f0af4f8a2f4f50bcb4386431319f3990cef583',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '0014418b70ff4870cfbb77ee3709dc469043cee59a28',
            tokens: 99000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff010052020000000183f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f420000000000ffffffff01b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28000000000001012ba086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d4215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a9223208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc04215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d769205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc001172050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac001182039d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e37320000',
        taproot_inputs: [
          {
            script_signatures: [
              {
                leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
                public_key: '028a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
                signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
              },
            ],
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedXOnlyPublicKeyForTaprootScriptSignature',
    msg: 'A script signature key that is not x only is rejected',
  },
  the_same_leaf_script_twice_is_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
          {
            id: '6aa8248ade0900f3d6195ab552fd4fd350cfe07cea93fe21f7bc83344a67b5ef',
            script: '',
            sequence: 4294967295,
            vout: 1,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '5120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734',
            tokens: 150000,
          },
          {
            script: '00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
            tokens: 40000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff0100a60200000002efb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0000000000ffffffffefb5674a3483bcf721fe93ea7ce0cf50d34ffd52b55a19d6f30009de8a24a86a0100000000ffffffff02f049020000000000225120ffd286d47c1895dccdec1243bdc12af662f50e1e51e6f0a6bdde919c4f98d734409c0000000000001600149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba000000000001012ba0860100000000002251209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f0001012ba0860100000000002251203a380de2b79559e2b880ab1764c3572f478acf2518a85d9b3b317bea6cea8e68000000',
        taproot_inputs: [
          {
            leaf_scripts: [
              {
                control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
                script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
              },
              {
                control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
                script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
              },
            ],
            vin: 1,
          },
        ],
      },
    },
    err: 'ExpectedUniqueTaprootLeafScriptsToUpdatePsbt',
    msg: 'The same leaf script twice is rejected',
  },
  two_script_signatures_for_the_same_key_and_leaf_are_rejected: {
    args: {
      transaction: {
        inputs: [
          {
            id: '421faeec23488d6a92f5d0e317f0af4f8a2f4f50bcb4386431319f3990cef583',
            script: '',
            sequence: 4294967295,
            vout: 0,
          },
        ],
        locktime: 0,
        outputs: [
          {
            script: '0014418b70ff4870cfbb77ee3709dc469043cee59a28',
            tokens: 99000,
          },
        ],
        version: 2,
      },
      update: {
        psbt: '70736274ff010052020000000183f5ce90399f31316438b4bc504f2f8a4faff017e3d0f5926a8d4823ecae1f420000000000ffffffff01b882010000000000160014418b70ff4870cfbb77ee3709dc469043cee59a28000000000001012ba086010000000000225120138c3b0e03d58e3083d4b6937616c1daa4f7c817d2a73897da56d4bedfde649d4215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac015fa73f3dd3658042721e0cdbb32ccb795e8c3d10d93586fb1941d9e867f9a9223208a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8acc04215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d769205a156f6bbf4c41d5b0fe21a1e3e58e91e09a520a81bf951b1b54e21a76945f56ac2080164e6231282b252a578845e54b159ddc840afa7e7a36cd38748de759538af1ba20e4459b069707a0b672d9fa4e5a3e5a44aec11375ff47baae3ce07fc075e10926ba529cc001172050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac001182039d2a633f314cbeb9215f55ef35566d4251fbede1109ec73555658c4db0e37320000',
        taproot_inputs: [
          {
            script_signatures: [
              {
                leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
                public_key: '8a94e1ab168aeccf47110e011a4535307e930d05eee5c8c009abae06f56c54d8',
                signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
              },
              {
                leaf_hash: 'b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
                public_key: '8A94E1AB168AECCF47110E011A4535307E930D05EEE5C8C009ABAE06F56C54D8',
                signature: '60c27a73f70fb5693b1c4d5bba26c9085e3c804773763e5637070d51ce9b052d96320e50370625947b32b85d832a897e8e6ca97782b9fc035ac0b65287f5ddd1',
              },
            ],
            vin: 0,
          },
        ],
      },
    },
    err: 'ExpectedUniqueScriptSignaturesToUpdatePsbt',
    msg: 'Two script signatures for the same key and leaf are rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => checkUpdateArguments(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(checkUpdateArguments(args), result, 'Got expected result');

    return;
  });
});
