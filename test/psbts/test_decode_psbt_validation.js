const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodePsbt} = require('./../../');

// Test scenarios
const tests = {
  a_version_before_the_unsigned_transaction_is_accepted: {
    args: {
      psbt: '70736274ff01fb04000000000100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000000',
    },
    msg: 'Global keys may come before the unsigned transaction',
    result: {
      inputs: [{}],
      outputs: [{}],
      pairs: [
        {
          type: 'fb',
          value: '00000000',
        },
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
      ],
      unrecognized_attributes: [
        {
          type: 'fb',
          value: '00000000',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_global_section_without_a_transaction_is_rejected: {
    args: {
      psbt: '70736274ff01fb0400000000000000',
    },
    err: 'ExpectedUnsignedTransaction',
    msg: 'The whole global section is read before requiring a transaction',
  },
  a_global_section_that_ends_without_a_transaction_is_rejected: {
    args: {
      psbt: '70736274ff01fb0400000000',
    },
    err: 'ExpectedUnsignedTransaction',
    msg: 'A PSBT that ends in its global section needs a transaction',
  },
  an_unsupported_version_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000001fb0402000000000000',
    },
    err: 'UnsupportedPsbtVersion',
    msg: 'A PSBT version other than 0 is rejected',
  },
  an_incorrectly_sized_version_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000001fb03000000000000',
    },
    err: 'UnexpectedPsbtVersionByteLength',
    msg: 'A version that is not 4 bytes is rejected',
  },
  a_version_key_with_key_data_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000002fb000400000000000000',
    },
    err: 'InvalidPsbtVersionTypeKey',
    msg: 'A version key with key data is rejected',
  },
  a_key_value_after_the_final_section_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000000001fc0100',
    },
    err: 'UnexpectedDataAfterFinalPsbtSection',
    msg: 'A key value pair after the final section is rejected',
  },
  a_separator_after_the_final_section_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000000000',
    },
    err: 'UnexpectedDataAfterFinalPsbtSection',
    msg: 'An extra separator after the final section is rejected',
  },
  a_value_missing_promised_bytes_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000008fc0570736274780004aa',
    },
    err: 'ExpectedMoreBytesForPsbtKeyOrValue',
    msg: 'A value with fewer bytes than its length promises is rejected',
  },
  a_key_missing_promised_bytes_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000005fc05',
    },
    err: 'ExpectedMoreBytesForPsbtKeyOrValue',
    msg: 'A key with fewer bytes than its length promises is rejected',
  },
  a_key_type_missing_bytes_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000002fd01010000',
    },
    err: 'InvalidPsbtKeyTypeEncoding',
    msg: 'A multi-byte key type with missing bytes is rejected',
  },
  a_non_minimal_key_type_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000003fd0100010000',
    },
    err: 'InvalidPsbtKeyTypeEncoding',
    msg: 'A key type that is not minimally encoded is rejected',
  },
  a_minimal_multi_byte_key_type_is_kept_as_unrecognized: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000004fdfd00aa010100',
    },
    msg: 'A valid multi-byte key type is kept as an unrecognized attribute',
    result: {
      inputs: [{}],
      outputs: [
        {
          unrecognized_attributes: [
            {
              type: 'fdfd00aa',
              value: '01',
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: 'fdfd00aa',
          value: '01',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_witness_utxo_before_a_non_witness_utxo_is_accepted: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001011f50c30000000000001600143333333333333333333333333333333333333333010072020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f87000000000000',
    },
    msg: 'Both UTXO forms are accepted with the witness UTXO first',
    result: {
      inputs: [
        {
          witness_utxo: {
            tokens: 50000,
            script_pub: '00143333333333333333333333333333333333333333',
          },
          non_witness_utxo: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '01',
          value: '50c30000000000001600143333333333333333333333333333333333333333',
        },
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_non_witness_utxo_before_a_witness_utxo_is_accepted: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000010072020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f870000000001011f50c300000000000016001433333333333333333333333333333333333333330000',
    },
    msg: 'Both UTXO forms are accepted with the non-witness UTXO first',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000',
          witness_utxo: {
            tokens: 50000,
            script_pub: '00143333333333333333333333333333333333333333',
          },
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000',
        },
        {
          type: '01',
          value: '50c30000000000001600143333333333333333333333333333333333333333',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_redeem_script_matching_the_spent_output_is_accepted: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80100000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000010072020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000010416001444444444444444444444444444444444444444440000',
    },
    msg: 'A redeem script matching the spent output is accepted',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000',
          redeem_script: '00144444444444444444444444444444444444444444',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80100000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000',
        },
        {
          type: '04',
          value: '00144444444444444444444444444444444444444444',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80100000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_redeem_script_matching_only_another_output_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000010072020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000010416001444444444444444444444444444444444444444440000',
    },
    err: 'RedeemScriptDoesNotMatchUtxo',
    msg: 'A redeem script matching only an unspent output is rejected',
  },
  a_missing_spent_output_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80500000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000010072020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0250c3000000000000160014333333333333333333333333333333333333333360ea00000000000017a91458753dfe4be2a8373e77ce6a77f1feb1050f847f8700000000010416001444444444444444444444444444444444444444440000',
    },
    err: 'ExpectedSpentOutputInNonWitnessUtxo',
    msg: 'A non-witness UTXO without the spent output is rejected',
  },
  a_final_witness_is_read_by_element_lengths: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000108fd57010251111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111fd010122222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222220000',
    },
    msg: 'A final witness is read by its element lengths and kept exactly',
    result: {
      inputs: [
        {
          final_scriptwitness: '51111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111fd01012222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '08',
          value: '0251111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111fd01012222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_final_witness_with_too_few_elements_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001080503015101aa0000',
    },
    err: 'InvalidScriptWitness',
    msg: 'A final witness with fewer elements than its count is rejected',
  },
  a_final_witness_with_a_truncated_element_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000108040105aabb0000',
    },
    err: 'InvalidScriptWitness',
    msg: 'A final witness element missing bytes is rejected',
  },
  a_tap_key_sig_key_with_key_data_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000002130040abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab0000',
    },
    err: 'InvalidTapKeySigTypeKey',
    msg: 'A tap key sig key with key data is rejected',
  },
  a_tap_internal_key_key_with_key_data_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000217002050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00000',
    },
    err: 'InvalidTapInternalKeyTypeKey',
    msg: 'A tap internal key key with key data is rejected',
  },
  a_tap_merkle_root_key_with_key_data_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000002180020eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000',
    },
    err: 'InvalidTapMerkleRootTypeKey',
    msg: 'A tap merkle root key with key data is rejected',
  },
  a_tap_tree_key_with_key_data_is_rejected: {
    args: {
      psbt: '70736274ff01005e0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000022512077777777777777777777777777777777777777777777777777777777777777770000000000000206000401c0015100',
    },
    err: 'InvalidOutputTapTreeTypeKey',
    msg: 'A tap tree key with key data is rejected',
  },
  a_witness_utxo_with_extra_script_bytes_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001011f50c300000000000001001433333333333333333333333333333333333333330000',
    },
    err: 'UnexpectedScriptPubLengthForWitnessUtxo',
    msg: 'A witness UTXO script longer than its stated length is rejected',
  },
  a_witness_utxo_with_missing_script_bytes_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001011e50c3000000000000161433333333333333333333333333333333333333330000',
    },
    err: 'UnexpectedScriptPubLengthForWitnessUtxo',
    msg: 'A witness UTXO script shorter than its stated length is rejected',
  },
  a_leaf_hash_count_beyond_the_value_is_rejected: {
    args: {
      psbt: '70736274ff01005e0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000002251207777777777777777777777777777777777777777777777777777777777777777000000000000210750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac009fe40420f00d90c6a4f00',
    },
    err: 'UnexpectedLeafHashesCountForTaprootDerivation',
    msg: 'A leaf hash count beyond the bytes present is rejected',
  },
  a_tap_derivation_without_a_fingerprint_is_rejected: {
    args: {
      psbt: '70736274ff01005e0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000002251207777777777777777777777777777777777777777777777777777777777777777000000000000210750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00300aabb00',
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A tap derivation without a key fingerprint is rejected',
  },
  a_tap_derivation_with_a_partial_path_is_rejected: {
    args: {
      psbt: '70736274ff01005e0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000002251207777777777777777777777777777777777777777777777777777777777777777000000000000210750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00700d90c6a4f560000',
    },
    err: 'ExpectedCompletePathElementsInBip32Derivation',
    msg: 'A tap derivation with a partial path element is rejected',
  },
  a_derivation_without_a_fingerprint_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000002202029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f02aabb00',
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A derivation without a key fingerprint is rejected',
  },
  a_tap_tree_leaf_missing_script_bytes_is_rejected: {
    args: {
      psbt: '70736274ff01005e0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060401c003aa00',
    },
    err: 'ExpectedFullScriptForTaprootTreeLeaf',
    msg: 'A tap tree leaf with fewer script bytes than promised is rejected',
  },
  every_output_derivation_is_kept: {
    args: {
      psbt: '70736274ff01005e0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000022512077777777777777777777777777777777777777777777777777777777777777770000000000002202029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f56000080000000800000008022020279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179810d90c6a4f560000800000008000000080210750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac03101c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1d90c6a4f56000080000000800000008000',
    },
    msg: 'Every output derivation is kept in a collection',
    result: {
      inputs: [{}],
      outputs: [
        {
          bip32_derivation: {
            fingerprint: 'd90c6a4f',
            leaf_hashes: [
              'c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1',
            ],
            path: `m/86'/0'/0'`,
            public_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
          },
          bip32_derivations: [
            {
              path: `m/86'/0'/0'`,
              fingerprint: 'd90c6a4f',
              public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
            },
            {
              path: `m/86'/0'/0'`,
              fingerprint: 'd90c6a4f',
              public_key: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
            },
            {
              fingerprint: 'd90c6a4f',
              leaf_hashes: [
                'c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1',
              ],
              path: `m/86'/0'/0'`,
              public_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000',
        },
        {
          type: '02029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          value: 'd90c6a4f560000800000008000000080',
        },
        {
          type: '020279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          value: 'd90c6a4f560000800000008000000080',
        },
        {
          type: '0750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
          value: '01c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1d90c6a4f560000800000008000000080',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000',
    },
  },
  every_tap_script_signature_is_kept: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000411450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c140abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab411450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c241abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab830000',
    },
    msg: 'Every tap script signature is kept with its own sighash type',
    result: {
      inputs: [
        {
          taproot_leaf_hash: 'c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2',
          taproot_leaf_public_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
          taproot_script_signature: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
          taproot_script_signatures: [
            {
              hash_type: 0,
              leaf_hash: 'c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1',
              public_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
              signature: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
            },
            {
              hash_type: 131,
              leaf_hash: 'c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2',
              public_key: '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
              signature: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
            },
          ],
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '1450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1',
          value: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
        },
        {
          type: '1450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2',
          value: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab83',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_sighash_type_before_a_tap_key_sig_is_kept: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001030401000000011341abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab830000',
    },
    msg: 'The input sighash type is kept apart from a later signature sighash',
    result: {
      inputs: [
        {
          sighash_type: 1,
          taproot_key_spend_sig: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
          taproot_key_spend_sig_hash_type: 131,
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '03',
          value: '01000000',
        },
        {
          type: '13',
          value: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab83',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_sighash_type_after_a_tap_key_sig_is_kept: {
    args: {
      psbt: '70736274ff0100520200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000011341abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab83010304010000000000',
    },
    msg: 'The input sighash type is kept apart from a signature sighash',
    result: {
      inputs: [
        {
          taproot_key_spend_sig: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
          taproot_key_spend_sig_hash_type: 131,
          sighash_type: 1,
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '13',
          value: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab83',
        },
        {
          type: '03',
          value: '01000000',
        },
      ],
      unsigned_transaction: '0200000001e1566307bde0cab07ccaba4fc101a34a102c436dcdcbc6a3d2e8da58fe8488e80000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_psbt_with_a_non_hex_character_is_rejected: {
    args: {
      psbt: '70736274ff01003d0200zz000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000000000',
    },
    err: 'ExpectedHexSerializedPartiallySignedBitcoinTransaction',
    msg: 'A PSBT with a non-hex character is rejected',
  },
  a_psbt_with_a_trailing_odd_digit_is_rejected: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a000000000000000',
    },
    err: 'ExpectedHexSerializedPartiallySignedBitcoinTransaction',
    msg: 'A PSBT with a leftover single hex digit is rejected',
  },
  a_psbt_that_is_not_text_is_rejected: {
    args: {
      psbt: 7,
    },
    err: 'ExpectedHexSerializedPartiallySignedBitcoinTransaction',
    msg: 'A PSBT that is not a string is rejected',
  },
  an_uppercase_hex_psbt_is_decoded: {
    args: {
      psbt: '70736274FF01003D020000000111111111111111111111111111111111111111111111111111111111111111110000000000FFFFFFFF01E803000000000000016A00000000000000',
    },
    msg: 'An uppercase hex PSBT is decoded',
    result: {
      inputs: [{}],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000',
    },
  },
  a_key_sig_with_a_zero_sighash_byte_is_rejected: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a0000000000011341abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab000000',
    },
    err: 'UnexpectedSigHashTypeForTaprootKeySignature',
    msg: 'A 65 byte key spend signature with a zero sighash byte is rejected',
  },
  a_key_sig_with_an_unknown_sighash_is_rejected: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a0000000000011341abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab840000',
    },
    err: 'UnexpectedSigHashTypeForTaprootKeySignature',
    msg: 'A key spend signature with an unknown sighash type is rejected',
  },
  a_script_sig_with_an_unknown_sighash_is_rejected: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a0000000000411450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c141abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab040000',
    },
    err: 'UnexpectedSigHashTypeForTaprootScriptSignature',
    msg: 'A script spend signature with an unknown sighash type is rejected',
  },
  a_key_sig_with_an_allowed_sighash_is_decoded: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a0000000000011341abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab820000',
    },
    msg: 'A key spend signature with an allowed sighash type is decoded',
    result: {
      inputs: [
        {
          taproot_key_spend_sig: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab',
          taproot_key_spend_sig_hash_type: 130,
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000',
        },
        {
          type: '13',
          value: 'abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab82',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000',
    },
  },
  a_leaf_script_version_must_match_its_control_block: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000002215c050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00251c20000',
    },
    err: 'UnexpectedControlBlockLeafVersionForLeafScript',
    msg: 'A leaf script version unlike its control block is rejected',
  },
  an_odd_leaf_script_version_is_rejected: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a00000000002215c150929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00251c10000',
    },
    err: 'InvalidLeafVersionForTapLeafScriptInput',
    msg: 'An odd leaf script version is rejected',
  },
  an_annex_tag_leaf_script_version_is_rejected: {
    args: {
      psbt: '70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000016a000000000022155050929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00251500000',
    },
    err: 'InvalidLeafVersionForTapLeafScriptInput',
    msg: 'A leaf script version equal to the annex tag is rejected',
  },
  an_empty_tap_tree_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060000',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'An empty tap tree is rejected',
  },
  a_tap_tree_with_a_missing_branch_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060401c0015100',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'A tap tree with a missing branch is rejected',
  },
  a_tap_tree_with_two_roots_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060800c0015100c0015100',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'A tap tree with two roots is rejected',
  },
  a_tap_tree_out_of_depth_first_order_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001061001c0015102c0015101c0015102c0015100',
    },
    err: 'ExpectedCompleteTaprootTree',
    msg: 'A tap tree whose leaves are not in depth first order is rejected',
  },
  a_tap_tree_that_is_too_deep_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060481c0015100',
    },
    err: 'UnexpectedDepthForTaprootTreeLeaf',
    msg: 'A tap tree deeper than 128 levels is rejected',
  },
  a_tap_tree_with_an_odd_leaf_version_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060801c1015101c0015100',
    },
    err: 'InvalidLeafVersionForTaprootTreeLeaf',
    msg: 'A tap tree leaf with an odd leaf version is rejected',
  },
  a_tap_tree_with_an_annex_tag_version_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060801c001510150015100',
    },
    err: 'InvalidLeafVersionForTaprootTreeLeaf',
    msg: 'A tap tree leaf with the annex tag as its version is rejected',
  },
  a_single_leaf_tap_tree_is_decoded: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060400c0015100',
    },
    msg: 'A tap tree that is a single leaf is decoded',
    result: {
      inputs: [{}],
      outputs: [
        {
          taproot_script_tree: [
            {
              depth: 0,
              version: 192,
              script: '51',
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000',
        },
        {
          type: '06',
          value: '00c00151',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000',
    },
  },
  an_uneven_complete_tap_tree_is_decoded: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000000001060c02c0015102c0015201c0015300',
    },
    msg: 'A complete tap tree with leaves at different depths is decoded',
    result: {
      inputs: [{}],
      outputs: [
        {
          taproot_script_tree: [
            {
              depth: 2,
              version: 192,
              script: '51',
            },
            {
              depth: 2,
              version: 192,
              script: '52',
            },
            {
              depth: 1,
              version: 192,
              script: '53',
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000',
        },
        {
          type: '06',
          value: '02c0015102c0015201c00153',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000225120777777777777777777777777777777777777777777777777777777777777777700000000',
    },
  },
  a_psbt_with_two_empty_inputs_and_outputs: {
    args: {
      psbt: '70736274ff010070020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220100000000ffffffff02e803000000000000016ae803000000000000016a000000000000000000',
    },
    msg: 'A PSBT with two empty inputs and outputs is decoded',
    result: {
      inputs: [{}, {}],
      outputs: [{}, {}],
      pairs: [
        {
          type: '00',
          value: '020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220100000000ffffffff02e803000000000000016ae803000000000000016a00000000',
        },
      ],
      unsigned_transaction: '020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220100000000ffffffff02e803000000000000016ae803000000000000016a00000000',
    },
  },
  an_uncompressed_public_key_is_kept_as_it_was_given: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000042020479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8473044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c0142060479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b810d90c6a4f0000008000000080000000800042020479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b810d90c6a4f00000080000000800000008000',
    },
    msg: 'Uncompressed public keys are not changed to compressed keys',
    result: {
      inputs: [
        {
          partial_sig: [
            {
              hash_type: 1,
              public_key: '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
              signature: '74018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c9973d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c',
            },
          ],
          bip32_derivations: [
            {
              path: `m/0'/0'/0'`,
              fingerprint: 'd90c6a4f',
              public_key: '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
            },
          ],
        },
      ],
      outputs: [
        {
          bip32_derivation: {
            path: `m/0'/0'/0'`,
            fingerprint: 'd90c6a4f',
            public_key: '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
          },
          bip32_derivations: [
            {
              path: `m/0'/0'/0'`,
              fingerprint: 'd90c6a4f',
              public_key: '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '020479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
          value: '3044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01',
        },
        {
          type: '060479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
          value: 'd90c6a4f000000800000008000000080',
        },
        {
          type: '020479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
          value: 'd90c6a4f000000800000008000000080',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_partial_signature_with_an_oversized_number_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000022020279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483045022101111111111111111111111111111111111111111111111111111111111111111102202222222222222222222222222222222222222222222222222222222222222222010000',
    },
    err: 'ExpectedValidPartialSignature',
    msg: 'A signature number that does not fit is rejected',
  },
  a_version_2_global_field_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000001020402000000000000',
    },
    err: 'UnexpectedPsbtVersion2GlobalField',
    msg: 'A global field reserved for version 2 is rejected',
  },
  a_version_2_silent_payment_global_field_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000022070279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798000000',
    },
    err: 'UnexpectedPsbtVersion2GlobalField',
    msg: 'A global silent payment field reserved for version 2 is rejected',
  },
  a_version_2_input_field_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000010e2011111111111111111111111111111111111111111111111111111111111111110000',
    },
    err: 'UnexpectedPsbtVersion2InputField',
    msg: 'An input field reserved for version 2 is rejected',
  },
  a_version_2_output_field_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000000104160014555555555555555555555555555555555555555500',
    },
    err: 'UnexpectedPsbtVersion2OutputField',
    msg: 'An output field reserved for version 2 is rejected',
  },
  a_global_xpub_with_a_matching_key_origin_is_accepted: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004f010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179808d90c6a4f000000804f010488b21e000000000000000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179804d90c6a4f000000',
    },
    msg: 'A global xpub with a path for each depth is accepted',
    result: {
      inputs: [{}],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          value: 'd90c6a4f00000080',
        },
        {
          type: '010488b21e000000000000000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          value: 'd90c6a4f',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
      unrecognized_attributes: [
        {
          type: '010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          value: 'd90c6a4f00000080',
        },
        {
          type: '010488b21e000000000000000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
          value: 'd90c6a4f',
        },
      ],
    },
  },
  a_global_xpub_with_a_short_key_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004e010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81708d90c6a4f00000080000000',
    },
    err: 'ExpectedSerializedExtendedPublicKeyForGlobalXpub',
    msg: 'A global xpub key must be a complete extended public key',
  },
  a_global_xpub_with_an_invalid_public_key_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004f010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff08d90c6a4f00000080000000',
    },
    err: 'InvalidPublicKeyForGlobalXpub',
    msg: 'A global xpub must have a valid public key',
  },
  a_global_master_xpub_with_a_parent_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004f010488b21e00d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179804d90c6a4f000000',
    },
    err: 'UnexpectedParentForMasterGlobalXpub',
    msg: 'A depth zero global xpub cannot have a parent',
  },
  a_global_xpub_without_a_fingerprint_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004f010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179802d90c000000',
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A global xpub key origin must have a fingerprint',
  },
  a_global_xpub_with_a_partial_path_element_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004f010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179807d90c6a4f000000000000',
    },
    err: 'ExpectedCompletePathElementsInBip32Derivation',
    msg: 'A global xpub key origin must have whole path elements',
  },
  a_global_xpub_with_a_path_longer_than_its_depth_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000004f010488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980cd90c6a4f0000008000000080000000',
    },
    err: 'UnexpectedPathLengthForGlobalXpubDepth',
    msg: 'A global xpub path must match its depth',
  },
  proprietary_keys_with_identifiers_and_subtypes_are_accepted: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000008fc0570736274780003c0ffee09fc00fe00000002abcd00000cfc057073627478fd0001beef01010008fc05707362747801010200',
    },
    msg: 'Proprietary keys with an identifier and subtype are kept',
    result: {
      inputs: [
        {
          unrecognized_attributes: [
            {
              type: 'fc057073627478fd0001beef',
              value: '01',
            },
          ],
        },
      ],
      outputs: [
        {
          unrecognized_attributes: [
            {
              type: 'fc05707362747801',
              value: '02',
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: 'fc05707362747800',
          value: 'c0ffee',
        },
        {
          type: 'fc00fe00000002abcd',
          value: '',
        },
        {
          type: 'fc057073627478fd0001beef',
          value: '01',
        },
        {
          type: 'fc05707362747801',
          value: '02',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
      unrecognized_attributes: [
        {
          type: 'fc05707362747800',
          value: 'c0ffee',
        },
        {
          type: 'fc00fe00000002abcd',
          value: '',
        },
      ],
    },
  },
  a_proprietary_key_without_an_identifier_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000001fc0100000000',
    },
    err: 'ExpectedIdentifierInProprietaryKey',
    msg: 'A proprietary key must have an identifier',
  },
  a_proprietary_key_with_a_cut_off_identifier_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000004fc05707301000000',
    },
    err: 'ExpectedIdentifierInProprietaryKey',
    msg: 'A proprietary key identifier must be complete',
  },
  a_proprietary_key_without_a_subtype_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000007fc057073627478010000',
    },
    err: 'ExpectedSubtypeInProprietaryKey',
    msg: 'A proprietary key must have a subtype',
  },
  a_proprietary_key_with_a_non_minimal_subtype_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000afc057073627478fd010001000000',
    },
    err: 'ExpectedSubtypeInProprietaryKey',
    msg: 'A proprietary key subtype must be minimally encoded',
  },
  a_proprietary_key_with_an_oversized_subtype_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000007fc00fe0100000200000000',
    },
    err: 'ExpectedProprietaryKeySubtypeWithinSizeLimit',
    msg: 'A proprietary key subtype above 0x02000000 is rejected',
  },
  hash_preimages_that_match_their_hashes_are_decoded: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000150a5f0db60133b07c60425104ce7c62f3d797af667a08707265696d616765210b107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f08707265696d616765150c5d134d6fcd67e60ff01353700cd6aaa2bf568c7008707265696d616765210d6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd533308707265696d6167650000',
    },
    msg: 'Hash preimages that hash to their keys are decoded',
    result: {
      inputs: [
        {
          preimages: [
            {
              hash: '5f0db60133b07c60425104ce7c62f3d797af667a',
              hash_function: 'ripemd160',
              preimage: '707265696d616765',
            },
            {
              hash: '107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f',
              hash_function: 'sha256',
              preimage: '707265696d616765',
            },
            {
              hash: '5d134d6fcd67e60ff01353700cd6aaa2bf568c70',
              hash_function: 'hash160',
              preimage: '707265696d616765',
            },
            {
              hash: '6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333',
              hash_function: 'hash256',
              preimage: '707265696d616765',
            },
          ],
        },
      ],
      outputs: [
        {

        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '0a5f0db60133b07c60425104ce7c62f3d797af667a',
          value: '707265696d616765',
        },
        {
          type: '0b107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f',
          value: '707265696d616765',
        },
        {
          type: '0c5d134d6fcd67e60ff01353700cd6aaa2bf568c70',
          value: '707265696d616765',
        },
        {
          type: '0d6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333',
          value: '707265696d616765',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_preimage_without_a_hash_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000010b08707265696d6167650000',
    },
    err: 'UnexpectedHashLengthForPreimage',
    msg: 'A hash preimage key must contain the hash',
  },
  a_preimage_with_the_wrong_hash_length_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000150b5f0db60133b07c60425104ce7c62f3d797af667a08707265696d6167650000',
    },
    err: 'UnexpectedHashLengthForPreimage',
    msg: 'A hash preimage key must have the hash length of its type',
  },
  a_preimage_that_does_not_match_its_hash_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000210d107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f08707265696d6167650000',
    },
    err: 'ExpectedPreimageMatchingHash',
    msg: 'A hash preimage must hash to its key',
  },
  a_key_type_above_the_largest_compact_size_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000000affffffffffffffff7faa01bb0000',
    },
    err: 'ExpectedPsbtKeyTypeWithinSizeLimit',
    msg: 'Key types above 0x02000000 are rejected, as in Bitcoin Core',
  },
  the_largest_key_type_is_kept_as_unrecognized: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000006fe00000002aa01bb0000',
    },
    msg: 'A key type of 0x02000000 is kept as an unrecognized attribute',
    result: {
      inputs: [
        {
          unrecognized_attributes: [
            {
              type: 'fe00000002aa',
              value: 'bb',
            },
          ],
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: 'fe00000002aa',
          value: 'bb',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_key_type_just_above_the_largest_size_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000006fe01000002aa01bb0000',
    },
    err: 'ExpectedPsbtKeyTypeWithinSizeLimit',
    msg: 'A key type of 0x02000001 is rejected',
  },
  a_key_length_above_the_largest_compact_size_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000fe01000002aa',
    },
    err: 'ExpectedPsbtKeyOrValueWithinSizeLimit',
    msg: 'A key longer than 0x02000000 bytes is rejected',
  },
  a_value_length_above_the_largest_compact_size_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001aafe01000002',
    },
    err: 'ExpectedPsbtKeyOrValueWithinSizeLimit',
    msg: 'A value longer than 0x02000000 bytes is rejected',
  },
  a_value_of_the_largest_compact_size_needs_its_bytes: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000001aafe00000002',
    },
    err: 'ExpectedMoreBytesForPsbtKeyOrValue',
    msg: 'A value of 0x02000000 bytes must have all of its bytes',
  },
  a_non_minimal_very_large_key_type_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000009ff010000000000000001bb0000',
    },
    err: 'InvalidPsbtKeyTypeEncoding',
    msg: 'Key types must be minimally encoded at any size',
  },
  a_transaction_without_inputs_is_read_in_the_legacy_format: {
    args: {
      psbt: '70736274ff01002902000000000170aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d000000000000',
    },
    msg: 'An unsigned transaction without inputs is not read as SegWit',
    result: {
      inputs: [],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '02000000000170aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00000000',
        },
      ],
      unsigned_transaction: '02000000000170aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00000000',
    },
  },
  a_native_witness_script_that_matches_its_output_is_accepted: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0150c30000000000001600145555555555555555555555555555555555555555000000000001012b50c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260010501510000',
    },
    msg: 'A witness script hashing to its native output is accepted',
    result: {
      inputs: [
        {
          witness_utxo: {
            tokens: 50000,
            script_pub: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
          },
          witness_script: '51',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '01',
          value: '50c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
        },
        {
          type: '05',
          value: '51',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_native_witness_script_that_does_not_match_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0150c30000000000001600145555555555555555555555555555555555555555000000000001012b50c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260010501520000',
    },
    err: 'WitnessScriptDoesNotMatchUtxo',
    msg: 'A witness script not hashing to its native output is rejected',
  },
  an_ordinary_redeem_script_for_a_nested_witness_output_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0150c30000000000001600145555555555555555555555555555555555555555000000000001012050c300000000000017a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87010401510000',
    },
    err: 'ExpectedWitnessProgramForNestedRedeemScript',
    msg: 'A nested output with a non-witness-program redeem is rejected',
  },
  an_empty_redeem_script_for_a_nested_witness_output_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff0150c30000000000001600145555555555555555555555555555555555555555000000000001012050c300000000000017a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb870104000000',
    },
    err: 'ExpectedWitnessVersion',
    msg: 'An empty redeem script for a nested witness output is rejected',
  },
  an_empty_redeem_script_that_matches_is_accepted: {
    args: {
      psbt: '70736274ff0100520200000001655b92a9244539b0a7b39d982d8e4c5be8a6534c3d11a885775d9bef8d9cca1b0000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010053020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87000000000104000000',
    },
    msg: 'An empty redeem script that the spent output pays to is accepted',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb8700000000',
          redeem_script: '',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001655b92a9244539b0a7b39d982d8e4c5be8a6534c3d11a885775d9bef8d9cca1b0000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb8700000000',
        },
        {
          type: '04',
          value: '',
        },
      ],
      unsigned_transaction: '0200000001655b92a9244539b0a7b39d982d8e4c5be8a6534c3d11a885775d9bef8d9cca1b0000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  an_empty_redeem_script_that_does_not_match_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001f909e7c7d0a55721976d0246da3d1dd0fac9082af34752cf71a1076299c3645e0000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010053020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87000000000104000000',
    },
    err: 'RedeemScriptDoesNotMatchUtxo',
    msg: 'An empty redeem script the spent output does not pay is rejected',
  },
  a_witness_script_matching_a_spent_witness_output_is_accepted: {
    args: {
      psbt: '70736274ff010052020000000172d1d92f961d9277c8f2615dd25f65f5d4730357b8b2a6e92aaa700b3cb516c90000000000ffffffff0150c30000000000001600145555555555555555555555555555555555555555000000000001005e020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc3326000000000010501510000',
    },
    msg: 'A witness script hashing to a full UTXO witness output is accepted',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc3326000000000',
          witness_script: '51',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '020000000172d1d92f961d9277c8f2615dd25f65f5d4730357b8b2a6e92aaa700b3cb516c90000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc3326000000000',
        },
        {
          type: '05',
          value: '51',
        },
      ],
      unsigned_transaction: '020000000172d1d92f961d9277c8f2615dd25f65f5d4730357b8b2a6e92aaa700b3cb516c90000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_witness_script_not_matching_a_spent_witness_output_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000172d1d92f961d9277c8f2615dd25f65f5d4730357b8b2a6e92aaa700b3cb516c90000000000ffffffff0150c30000000000001600145555555555555555555555555555555555555555000000000001005e020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c30000000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc3326000000000010501520000',
    },
    err: 'WitnessScriptDoesNotMatchUtxo',
    msg: 'A witness script unlike a full UTXO witness output is rejected',
  },
  a_nested_witness_script_matching_its_redeem_script_is_accepted: {
    args: {
      psbt: '70736274ff01005202000000019b9b8b1e9aca71aef1a5c186388edf928e13dd33faacfea7f6e51b41f29c226b0000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010053020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a91472c44f957fc011d97e3406667dca5b1c930c4026870000000001042200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260010501510000',
    },
    msg: 'A witness script hashing to a full UTXO redeem program is accepted',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a91472c44f957fc011d97e3406667dca5b1c930c40268700000000',
          redeem_script: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
          witness_script: '51',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '02000000019b9b8b1e9aca71aef1a5c186388edf928e13dd33faacfea7f6e51b41f29c226b0000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a91472c44f957fc011d97e3406667dca5b1c930c40268700000000',
        },
        {
          type: '04',
          value: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
        },
        {
          type: '05',
          value: '51',
        },
      ],
      unsigned_transaction: '02000000019b9b8b1e9aca71aef1a5c186388edf928e13dd33faacfea7f6e51b41f29c226b0000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_nested_witness_script_not_matching_its_redeem_script_is_rejected: {
    args: {
      psbt: '70736274ff01005202000000019b9b8b1e9aca71aef1a5c186388edf928e13dd33faacfea7f6e51b41f29c226b0000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010053020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c300000000000017a91472c44f957fc011d97e3406667dca5b1c930c4026870000000001042200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260010501520000',
    },
    err: 'InvalidRedeemScriptHashForWitnessScript',
    msg: 'A witness script unlike a full UTXO redeem program is rejected',
  },
  a_witness_script_for_a_spent_output_without_a_program_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001775bec09ff040a5dad414d3f83d5bfecce042341c3ff282e72e6bd9ac1b9b83e0000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010055020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c30000000000001976a914111111111111111111111111111111111111111188ac00000000010501510000',
    },
    err: 'WitnessScriptDoesNotMatchUtxo',
    msg: 'A witness script for a full UTXO without a program is rejected',
  },
  a_previous_transaction_that_the_input_spends_is_accepted: {
    args: {
      psbt: '70736274ff0100520200000001284962f42317232fbf9499086ea66d4a21ae12c1ad1dafd09e7db382164466870000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010052020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c30000000000001600143333333333333333333333333333333333333333000000000000',
    },
    msg: 'A full previous transaction with the spent id is accepted',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c3000000000000160014333333333333333333333333333333333333333300000000',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '0200000001284962f42317232fbf9499086ea66d4a21ae12c1ad1dafd09e7db382164466870000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '020000000199999999999999999999999999999999999999999999999999999999999999990000000000ffffffff0150c3000000000000160014333333333333333333333333333333333333333300000000',
        },
      ],
      unsigned_transaction: '0200000001284962f42317232fbf9499086ea66d4a21ae12c1ad1dafd09e7db382164466870000000000ffffffff0150c3000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_previous_transaction_that_the_input_does_not_spend_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001284962f42317232fbf9499086ea66d4a21ae12c1ad1dafd09e7db382164466870000000000ffffffff0150c300000000000016001455555555555555555555555555555555555555550000000000010052020000000198989898989898989898989898989898989898989898989898989898989898980000000000ffffffff0150c30000000000001600143333333333333333333333333333333333333333000000000000',
    },
    err: 'NonWitnessUtxoDoesNotMatchOutpoint',
    msg: 'A full previous transaction with a different id is rejected',
  },
  full_and_witness_utxos_describing_the_same_output_are_accepted: {
    args: {
      psbt: '70736274ff01005202000000012dc300370975c7cee79e3224ea1dfe44a821e35c68b9bd431fc5ec70805a5f640000000000ffffffff0130750000000000001600145555555555555555555555555555555555555555000000000001005202000000010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0000000000ffffffff01409c00000000000016001444444444444444444444444444444444444444440000000001011f409c00000000000016001444444444444444444444444444444444444444440000',
    },
    msg: 'Full and witness UTXOs of the same spent output are accepted',
    result: {
      inputs: [
        {
          non_witness_utxo: '02000000010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0000000000ffffffff01409c000000000000160014444444444444444444444444444444444444444400000000',
          witness_utxo: {
            script_pub: '00144444444444444444444444444444444444444444',
            tokens: 40000,
          },
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '02000000012dc300370975c7cee79e3224ea1dfe44a821e35c68b9bd431fc5ec70805a5f640000000000ffffffff013075000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '00',
          value: '02000000010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0000000000ffffffff01409c000000000000160014444444444444444444444444444444444444444400000000',
        },
        {
          type: '01',
          value: '409c0000000000001600144444444444444444444444444444444444444444',
        },
      ],
      unsigned_transaction: '02000000012dc300370975c7cee79e3224ea1dfe44a821e35c68b9bd431fc5ec70805a5f640000000000ffffffff013075000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_witness_utxo_with_other_tokens_than_the_full_utxo_is_rejected: {
    args: {
      psbt: '70736274ff01005202000000012dc300370975c7cee79e3224ea1dfe44a821e35c68b9bd431fc5ec70805a5f640000000000ffffffff0130750000000000001600145555555555555555555555555555555555555555000000000001005202000000010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0000000000ffffffff01409c00000000000016001444444444444444444444444444444444444444440000000001011f419c00000000000016001444444444444444444444444444444444444444440000',
    },
    err: 'WitnessUtxoDoesNotMatchNonWitnessUtxo',
    msg: 'A witness UTXO with tokens unlike the full UTXO is rejected',
  },
  a_witness_utxo_with_another_script_than_the_full_utxo_is_rejected: {
    args: {
      psbt: '70736274ff01005202000000012dc300370975c7cee79e3224ea1dfe44a821e35c68b9bd431fc5ec70805a5f640000000000ffffffff0130750000000000001600145555555555555555555555555555555555555555000000000001005202000000010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0000000000ffffffff01409c00000000000016001444444444444444444444444444444444444444440000000001011f409c00000000000016001445454545454545454545454545454545454545450000',
    },
    err: 'WitnessUtxoDoesNotMatchNonWitnessUtxo',
    msg: 'A witness UTXO with a script unlike the full UTXO is rejected',
  },
  a_duplicate_output_key_is_rejected: {
    args: {
      psbt: '70736274ff01003f0200000001a761bc70d231afbf215da1123740c58454632f240514d03c2566c441b04a99740000000000ffffffff010000000000000000036a01aa000000000000010001510100015200',
    },
    err: 'UnexpectedDuplicateOutputKey',
    msg: 'A key used twice in an output is rejected',
  },
  an_unsigned_transaction_spending_an_outpoint_twice_is_rejected: {
    args: {
      psbt: '70736274ff010066020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff11111111111111111111111111111111111111111111111111111111111111110000000000ffffffff010000000000000000016a0000000000000000',
    },
    err: 'UnexpectedDuplicateInputOutpoint',
    msg: 'An unsigned transaction spending one outpoint twice is rejected',
  },
  inputs_spending_one_previous_transaction_are_decoded: {
    args: {
      psbt: '70736274ff01006602000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10100000000ffffffff010000000000000000016a0000000000010071020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff0288130000000000001600143333333333333333333333333333333333333333701700000000000016001444444444444444444444444444444444444444440000000000010071020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff028813000000000000160014333333333333333333333333333333333333333370170000000000001600144444444444444444444444444444444444444444000000000000',
    },
    msg: 'Inputs spending outputs of one previous transaction are decoded',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff02881300000000000016001433333333333333333333333333333333333333337017000000000000160014444444444444444444444444444444444444444400000000',
        },
        {
          non_witness_utxo: '020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff02881300000000000016001433333333333333333333333333333333333333337017000000000000160014444444444444444444444444444444444444444400000000',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '02000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10100000000ffffffff010000000000000000016a00000000',
        },
        {
          type: '00',
          value: '020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff02881300000000000016001433333333333333333333333333333333333333337017000000000000160014444444444444444444444444444444444444444400000000',
        },
        {
          type: '00',
          value: '020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff02881300000000000016001433333333333333333333333333333333333333337017000000000000160014444444444444444444444444444444444444444400000000',
        },
      ],
      unsigned_transaction: '02000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10100000000ffffffff010000000000000000016a00000000',
    },
  },
  a_previous_transaction_in_another_serialization_is_decoded: {
    args: {
      psbt: '70736274ff01006602000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10100000000ffffffff010000000000000000016a0000000000010071020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff028813000000000000160014333333333333333333333333333333333333333370170000000000001600144444444444444444444444444444444444444444000000000001007f0200000000010112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff028813000000000000160014333333333333333333333333333333333333333370170000000000001600144444444444444444444444444444444444444444010aabababababababababab000000000000',
    },
    msg: 'A previous transaction in another serialization is decoded',
    result: {
      inputs: [
        {
          non_witness_utxo: '020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff02881300000000000016001433333333333333333333333333333333333333337017000000000000160014444444444444444444444444444444444444444400000000',
        },
        {
          non_witness_utxo: '0200000000010112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff028813000000000000160014333333333333333333333333333333333333333370170000000000001600144444444444444444444444444444444444444444010aabababababababababab00000000',
        },
      ],
      outputs: [{}],
      pairs: [
        {
          type: '00',
          value: '02000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10100000000ffffffff010000000000000000016a00000000',
        },
        {
          type: '00',
          value: '020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff02881300000000000016001433333333333333333333333333333333333333337017000000000000160014444444444444444444444444444444444444444400000000',
        },
        {
          type: '00',
          value: '0200000000010112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff028813000000000000160014333333333333333333333333333333333333333370170000000000001600144444444444444444444444444444444444444444010aabababababababababab00000000',
        },
      ],
      unsigned_transaction: '02000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10100000000ffffffff010000000000000000016a00000000',
    },
  },
  a_shared_previous_transaction_without_the_spent_output_is_rejected: {
    args: {
      psbt: '70736274ff01006602000000024055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10000000000ffffffff4055d13a553e32ef2a0b57353ee83993c65d58d908d9aa009208565154f0c5b10200000000ffffffff010000000000000000016a0000000000010071020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff0288130000000000001600143333333333333333333333333333333333333333701700000000000016001444444444444444444444444444444444444444440000000000010071020000000112121212121212121212121212121212121212121212121212121212121212120000000000ffffffff028813000000000000160014333333333333333333333333333333333333333370170000000000001600144444444444444444444444444444444444444444000000000000',
    },
    err: 'ExpectedSpentOutputInNonWitnessUtxo',
    msg: 'A shared previous transaction without a spent output is rejected',
  },
  a_partial_signature_with_a_zero_sighash_type_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000160014777777777777777777777777777777777777777700000000002202034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa47304402200ec649311b3a9bbc03074f57c5cd1e3428921f3f6d5756c55e1af678e271e9c202203e08f25994791b8dc65bf79ada8e2b5d6a83bf6f6399852776833456997bf734000000',
    },
    err: 'UnexpectedSigHashTypeForPartialSignature',
    msg: 'A partial signature with sighash type 0 is rejected',
  },
  a_partial_signature_with_an_undefined_sighash_type_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000160014777777777777777777777777777777777777777700000000002202034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa47304402200ec649311b3a9bbc03074f57c5cd1e3428921f3f6d5756c55e1af678e271e9c202203e08f25994791b8dc65bf79ada8e2b5d6a83bf6f6399852776833456997bf734040000',
    },
    err: 'UnexpectedSigHashTypeForPartialSignature',
    msg: 'A partial signature with an undefined sighash type is rejected',
  },
  an_output_redeem_script_for_a_witness_output_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000016001477777777777777777777777777777777777777770000000000000100015100',
    },
    err: 'RedeemScriptDoesNotMatchOutput',
    msg: 'An output redeem script for a witness output is rejected',
  },
  an_output_redeem_script_that_is_not_paid_is_rejected: {
    args: {
      psbt: '70736274ff010053020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000017a9143333333333333333333333333333333333333333870000000000000100015100',
    },
    err: 'RedeemScriptDoesNotMatchOutput',
    msg: 'An output redeem script that the output does not pay is rejected',
  },
  an_output_witness_script_that_is_not_paid_is_rejected: {
    args: {
      psbt: '70736274ff01005e020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000022002033333333333333333333333333333333333333333333333333333333333333330000000000000101015100',
    },
    err: 'WitnessScriptDoesNotMatchOutput',
    msg: 'An output witness script that the output does not pay is rejected',
  },
  an_output_nested_redeem_script_that_is_not_a_program_is_rejected: {
    args: {
      psbt: '70736274ff010053020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000017a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87000000000000010001510101015100',
    },
    err: 'ExpectedWitnessProgramForNestedRedeemScript',
    msg: 'A nested output redeem script must be a witness program',
  },
  output_scripts_that_the_output_pays_are_decoded: {
    args: {
      psbt: '70736274ff010053020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000017a91472c44f957fc011d97e3406667dca5b1c930c40268700000000000001002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc332600101015100',
    },
    msg: 'Output redeem and witness scripts that the output pays are decoded',
    result: {
      inputs: [{}],
      outputs: [
        {
          redeem_script: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
          witness_script: '51',
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000017a91472c44f957fc011d97e3406667dca5b1c930c40268700000000',
        },
        {
          type: '00',
          value: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
        },
        {
          type: '01',
          value: '51',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e80300000000000017a91472c44f957fc011d97e3406667dca5b1c930c40268700000000',
    },
  },
  a_taproot_internal_key_on_a_witness_key_output_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e8030000000000001600147777777777777777777777777777777777777777000000000000010520797979797979797979797979797979797979797979797979797979797979797900',
    },
    err: 'UnexpectedTaprootFieldForNonTaprootOutput',
    msg: 'A taproot internal key on a non taproot output is rejected',
  },
  a_taproot_field_on_a_short_version_1_program_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e8030000000000001651147777777777777777777777777777777777777777000000000000010520797979797979797979797979797979797979797979797979797979797979797900',
    },
    err: 'UnexpectedTaprootFieldForNonTaprootOutput',
    msg: 'A taproot field on a version 1 program of 20 bytes is rejected',
  },
  a_witness_utxo_without_a_script_length_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e8030000000000001600147777777777777777777777777777777777777777000000000001010805000000000000000000',
    },
    err: 'ExpectedScriptPubLengthForWitnessUtxo',
    msg: 'A witness UTXO without a script length is rejected',
  },
  a_witness_utxo_with_a_padded_script_length_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000160014777777777777777777777777777777777777777700000000000101210500000000000000fd1600001422222222222222222222222222222222222222220000',
    },
    err: 'ExpectedScriptPubLengthForWitnessUtxo',
    msg: 'A witness UTXO with a padded script length is rejected',
  },
  a_taproot_field_of_an_input_spending_a_witness_key_is_rejected: {
    args: {
      psbt: '70736274ff01005202000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c30000000000001600147777777777777777777777777777777777777777000000000001011fa086010000000000160014fc7250a211deddc70ee5a2738de5f07817351cef011340abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab0000',
    },
    err: 'UnexpectedTaprootFieldForNonTaprootInput',
    msg: 'A taproot field of an input that spends a key hash is rejected',
  },
  a_taproot_field_of_an_input_spending_a_legacy_output_is_rejected: {
    args: {
      psbt: '70736274ff0100520200000001b67345971a27c2c811ffabafa7a8d71a0cf89f38cc7b5a82790a56080cf0d9e00000000000ffffffff0150c30000000000001600147777777777777777777777777777777777777777000000000001172077777777777777777777777777777777777777777777777777777777777777770100550200000001e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e50000000000ffffffff01a0860100000000001976a914fc7250a211deddc70ee5a2738de5f07817351cef88ac000000000000',
    },
    err: 'UnexpectedTaprootFieldForNonTaprootInput',
    msg: 'A taproot field of an input spending a legacy output is rejected',
  },
  a_taproot_field_of_an_input_without_a_utxo_is_accepted: {
    args: {
      psbt: '70736274ff01005202000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c30000000000001600147777777777777777777777777777777777777777000000000001172077777777777777777777777777777777777777777777777777777777777777770000',
    },
    msg: 'A taproot field of an input without a known spent output is kept',
    result: {
      inputs: [
        {
          taproot_internal_key: '7777777777777777777777777777777777777777777777777777777777777777',
        },
      ],
      outputs: [
        {},
      ],
      pairs: [
        {
          type: '00',
          value: '02000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c3000000000000160014777777777777777777777777777777777777777700000000',
        },
        {
          type: '17',
          value: '7777777777777777777777777777777777777777777777777777777777777777',
        },
      ],
      unsigned_transaction: '02000000016274b8a4b394b2d9b97b3c1290fdccfa83f10042f628c4c0d8686d90b41db7490000000000ffffffff0150c3000000000000160014777777777777777777777777777777777777777700000000',
    },
  },
  musig2_fields_are_checked_and_decoded: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000221a02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd134202c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9431b02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd134202c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9631c02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13424242424242424242424242424242424242424242424242424242424242424220070707070707070707070707070707070707070707070707070707070707070700220802e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd134202c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f900',
    },
    msg: 'Valid MuSig2 fields of inputs and outputs are decoded',
    result: {
      inputs: [
        {
          musig2_partial_signatures: [
            {
              aggregate_key: '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
              leaf_hash: '4242424242424242424242424242424242424242424242424242424242424242',
              partial_signature: '0707070707070707070707070707070707070707070707070707070707070707',
              participant_key: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
            },
          ],
          musig2_participants: [
            {
              aggregate_key: '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
              participant_keys: [
                '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
                '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
              ],
            },
          ],
          musig2_public_nonces: [
            {
              aggregate_key: '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
              participant_key: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
              public_nonce: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
            },
          ],
        },
      ],
      outputs: [
        {
          musig2_participants: [
            {
              aggregate_key: '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
              participant_keys: [
                '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
                '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
              ],
            },
          ],
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '1a02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
          value: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
        },
        {
          type: '1b02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
          value: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
        },
        {
          type: '1c02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd134242424242424242424242424242424242424242424242424242424242424242',
          value: '0707070707070707070707070707070707070707070707070707070707070707',
        },
        {
          type: '0802e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
          value: '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_musig2_partial_signature_of_the_wrong_size_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000431c02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd131f070707070707070707070707070707070707070707070707070707070707070000',
    },
    err: 'ExpectedValidSizeForMusig2PartialSignature',
    msg: 'A MuSig2 partial signature must be 32 bytes',
  },
  a_musig2_output_with_an_invalid_aggregate_key_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c0000000000001600145555555555555555555555555555555555555555000000000000220802ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee500',
    },
    err: 'ExpectedValidMusig2AggregatePublicKey',
    msg: 'A MuSig2 output aggregate key must be a valid public key',
  },
  a_bip353_dnssec_proof_of_an_output_is_decoded: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000000135fd440e2773696d706c6540646e737365635f70726f6f665f74657374732e626974636f696e2e6e696e6a610673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e001110626974636f696e20697320636f6f6c210673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e003736626974636f696e3a3f62633d626331717a7477793678656e337a647474377a3076726761706d6a74667a3861636a6b6670356670376c0673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100002e00010000001e006100100d060000001e68a70b7e68948166d0e207626974636f696e056e696e6a61007e51ba5c43c4d18dc62a54d4647d1fcf2cfa594cd6bfddfe834c7b9bc6f1849490972441ea34283c6c7dbab3ed783deabebb3f1081ade02e57795a85220051bc07626974636f696e056e696e6a6100003000010001614500440100030dff753a27b08c3e48a642b210d6fcc444ff9ed4faf9c1241103db4ed3c19a95c3afbb52c0c02eb392ee048cc9e28ac2d272b1053bdc052bc18d5de05d7710196c07626974636f696e056e696e6a6100003000010001614500440101030df65551925ce6321888e685981823d617fbc10f329bffe4081bf18c2372632a5548010bf62e6556a92722629275e0bd001e3d7837d325a353f6a851c5b965259607626974636f696e056e696e6a6100002e000100016145006100300d0200093a806898c73468863d1c716c07626974636f696e056e696e6a610002fd1bf18c2ebb5ece5e28ca76bf30650695636c55633bccae8179c2d1ee7b97e78d188e08ffc869a8f67847bf557516ac12465ebea1acc281d6d636fdab612007626974636f696e056e696e6a6100002b000100000cfc0024716c0d023f7ad5a303e9c1cd1474b8df2ae56f3f82da8637ca55db4d9a2bb85960ca698e07626974636f696e056e696e6a6100002b000100000cfc0024768a0d02ce46a9aff9a06e789c1bdfe250b0ef6ba8d39a53b2a3427c551f5ad375e059b607626974636f696e056e696e6a6100002e000100000cfc0099002b080200000e1068a89268688cd4d892dc056e696e6a61004d88897d7d5f5d920ca436e81ee67b1bb22f1a96309693454ab9d0b06434794162cc42846a4b51a40475a5b44e940c04dd1ac2c902a190ca2251ae89184520b0f3f22c12c51403d0a6e1cd95792e8f6f5036cd2d50dbdfa5eba3b2ee70ff78d40dc2eba2cc899af26954a55e5b5d344d478cabd9423418495caee45c550b1144056e696e6a61000030000100000cfc0088010003080301000197edb59d4f181e2761dd8d0465854339afc71fd89e47155981ddd175cdce79477552aeaf7b5a08fc4ac6025555f60582f2060e630edfb35b9c7cc30990fb9c3dc9f2fd036c962f67b94c9670d4ceaacd77973bca82ab7c9615f7e4320dda5b6d74dec673017c6fa448b5542a804e08ac873c509c1945ff734c320491e4b18e6d056e696e6a61000030000100000cfc01080101030803010001c71e4c9dc49249a27b3ef42fcb8d56b4c3ac76715c7ad01c41d0d432590d15c3c62cee4b2d29ac35f2d72c9b32a70a0243cbd08aeebc9f6f1e0e63d9e1cdfe133c455a82435c0780b750012c942f7ed5b662eec8d9ae885a58993fa78d7561fedcd11d9e1c171acb02d0025837ba61a3c0a6756427414470c9ca0906b298168b5f4d9640e62e1b75dd06be664104ed32cfe447fa21f37401712c720a0dca4bb1bc20f3fa3103cad336bde20b16f73948e6b80dda0a528db536a958868c3870ecddcfb02dfb3cb4d22e2ad49a4b9f78c90ff6c7e10e301b3fb36fe859a94c30084660665741c14ff60d0535013fcf439840ecad82fc9278e4ace68ba95e708249056e696e6a61000030000100000cfc00880100030803010001d28cb7e2bb163d5815838bedeca1006dde8551b379cb963c8a2cb42bc360127e3a5cf88ffc851a67414815b875f65d78c39b58d2fb29a1d4e76d50cb6b4a58a11fe2fb7c1b6db7bf7d72f5a1401e381c57fcc76f599cc73f05095d2bd14d9895e4fa1cff21bd760598a734b640102d11bc159c6b2ae73dbfd2741518142584d1056e696e6a6100002e000100000cfc01190030080100000e1068a89268688cd4d8b402056e696e6a6100646e04cf5f76daa775ff98905ded3d2caad68d3198fc161340d558262c7ba7da28e7538a7f32d5a6485e4448037e8edf55759b7059fdc084f1017f790aa7c0d8f0e4af6c9af04e4afd16ce6052c30da59314c9c98075fd32bb77a81f34bea6190631b9d0a4351a764c14152ea217e6271647bf95b0df4c3d7cc00937bec01b65ad1b5209c976a4843e399f173f196a012c0876bc9afa3457d940d6ad7b9d50b3d496836d7342cf3aec75ac4785563e20574ddd2dab1cfb6b5da32508edf7186aa516b0451b221251652ee44353710cbe35928b79fff4293c5e8eff7ab371ce43595e2300305bda0108b911c3ef7d4d15c70d68686fddf28422d5fcbcdb967e84056e696e6a6100002b0001000151800024b4020802c8f816a7a575bdb2f997f682aab2653ba2cb5eddb69b036a30742a33befaf141056e696e6a6100002e0001000151800113002b08010001518068a55650689424c0b569007f4d7bbce2d77380e115f8469a3c6d1d4bd9be1145eeee843332f1d54da134a25f7d259ccfa36a2e833106139ba37bc28651b7717dabfc8c450e889c5d5d6d39d12f1004252fa08692794af4a7f29a94f6611f9b000ba899d90d6a32e91c54e63720811546b251fb265b7f62615391ab330f83a96841f0367347e67522112f63f3efda891ae0f7265ed5b89673f184027cdb9b5e94b16a9b1f99877cc8e078abf246cad1f76a48a34474977dbd89dd3b41f381df89a82e2939aeb06830f656253e4e347cd04ee6dba0c8377e818f919f80a7e6aefa0f8196d04845bc26b498b0115022ff75e363711e55337de505e50df69b840699160467516d15e8235aa4cf00003000010002a30001080100030803010001b11b182a464c3adc6535aa59613bda7a61cac86945c20b773095941194f4b9f516e8bd924b1e50e3fe83918b51e54529d4e5a1e45303df8462241d5e05979979ae5bf9c6c598c08a496e17f3bd3732d5aebe62667b61db1bbe178f27ac99408165a230d6aee78348e6c67789541f845b2ada96667f8dd16ae44f9e260c4a138b3bb1015965ebe609434a06464bd7d29bac47c3017e83c0f89bca1a9e3bdd0813715f3484292df589bc632e27d37efc02837cb85d770d5bd53a36edc99a8294771aa93cf22406f5506c8cf850ed85c1a475dee5c2d3700b3f5631d903524b849995c20cb407ed411f70b428ae3d642716fe239335aa961a752e67fb6dca0bf72900003000010002a30001080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d8700003000010002a30001080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b500003000010002a30001080100030803010001b6aec4b48567e2925a2d9c4fa4c96e6dddf86215a9bd8dd579c38ccb1199ed1be89946a7f72fc2633909a2792d0eed1b5afb2ee4c78d865a76d6cd9369d999c96af6be0a2274b8f2e9e0a0065bd20257570f08bc14c16f5616426881a83dbce6926e391c138a2ec317efa7349264de2e791c9b7d4a6048ee6eedf27bf1ece398ff0d229f18377cb1f6b98d1228ef217b8146c0c73851b89a6fc37c621ca187e16428a743ffea0072e185ef93e39525cee3ad01e0c94d2e511c8c313322c29ab91631e1856049a36898684c3056e5997473816fb547acb0be6e660bdfa89a5cb28b3669d8625f3f018c7b3b8a4860e774ee8261811ce7f96c461bc162c1a374f300002e00010002a3000113003008000002a30068a66180688ab2004f66007d114bf33e6d20e7588fdfde9a9e2a8ebd5593ce8bc06419e1d1a4afa8766abc1626504ea6243ca5fc9bce55a3f03c0e7eb488409690d84c3beb30f299da007ab69299d0e203c5b44b94328248768089a9b68982650e9ca2d37526307cbd9f06690e58c3c4a1703b1d1193ea0501417944b937b593294e339571eec42a3c700ce075d9c446e5d32bf979396c1c7935f69bd7df2826567fe582a3615d6095368be991b1e5dc39c0af3b0c39e0e353bbcb928e52e886193ac88da0cd8665ea992b642975aa5486f2e6514d0b5086c66ddd58fe8f7a27ecb128211e3ca1bdc4cad91f3cc9b63c526ebaea86075318e33bfc5a53c919e6f01262b24d178eb2cd04b100',
    },
    msg: 'A BIP 353 DNSSEC proof of an output is decoded',
    result: {
      inputs: [{}],
      outputs: [
        {
          dnssec_proof: {
            name: 'simple@dnssec_proof_tests.bitcoin.ninja',
            proof: '0673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e001110626974636f696e20697320636f6f6c210673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e003736626974636f696e3a3f62633d626331717a7477793678656e337a647474377a3076726761706d6a74667a3861636a6b6670356670376c0673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100002e00010000001e006100100d060000001e68a70b7e68948166d0e207626974636f696e056e696e6a61007e51ba5c43c4d18dc62a54d4647d1fcf2cfa594cd6bfddfe834c7b9bc6f1849490972441ea34283c6c7dbab3ed783deabebb3f1081ade02e57795a85220051bc07626974636f696e056e696e6a6100003000010001614500440100030dff753a27b08c3e48a642b210d6fcc444ff9ed4faf9c1241103db4ed3c19a95c3afbb52c0c02eb392ee048cc9e28ac2d272b1053bdc052bc18d5de05d7710196c07626974636f696e056e696e6a6100003000010001614500440101030df65551925ce6321888e685981823d617fbc10f329bffe4081bf18c2372632a5548010bf62e6556a92722629275e0bd001e3d7837d325a353f6a851c5b965259607626974636f696e056e696e6a6100002e000100016145006100300d0200093a806898c73468863d1c716c07626974636f696e056e696e6a610002fd1bf18c2ebb5ece5e28ca76bf30650695636c55633bccae8179c2d1ee7b97e78d188e08ffc869a8f67847bf557516ac12465ebea1acc281d6d636fdab612007626974636f696e056e696e6a6100002b000100000cfc0024716c0d023f7ad5a303e9c1cd1474b8df2ae56f3f82da8637ca55db4d9a2bb85960ca698e07626974636f696e056e696e6a6100002b000100000cfc0024768a0d02ce46a9aff9a06e789c1bdfe250b0ef6ba8d39a53b2a3427c551f5ad375e059b607626974636f696e056e696e6a6100002e000100000cfc0099002b080200000e1068a89268688cd4d892dc056e696e6a61004d88897d7d5f5d920ca436e81ee67b1bb22f1a96309693454ab9d0b06434794162cc42846a4b51a40475a5b44e940c04dd1ac2c902a190ca2251ae89184520b0f3f22c12c51403d0a6e1cd95792e8f6f5036cd2d50dbdfa5eba3b2ee70ff78d40dc2eba2cc899af26954a55e5b5d344d478cabd9423418495caee45c550b1144056e696e6a61000030000100000cfc0088010003080301000197edb59d4f181e2761dd8d0465854339afc71fd89e47155981ddd175cdce79477552aeaf7b5a08fc4ac6025555f60582f2060e630edfb35b9c7cc30990fb9c3dc9f2fd036c962f67b94c9670d4ceaacd77973bca82ab7c9615f7e4320dda5b6d74dec673017c6fa448b5542a804e08ac873c509c1945ff734c320491e4b18e6d056e696e6a61000030000100000cfc01080101030803010001c71e4c9dc49249a27b3ef42fcb8d56b4c3ac76715c7ad01c41d0d432590d15c3c62cee4b2d29ac35f2d72c9b32a70a0243cbd08aeebc9f6f1e0e63d9e1cdfe133c455a82435c0780b750012c942f7ed5b662eec8d9ae885a58993fa78d7561fedcd11d9e1c171acb02d0025837ba61a3c0a6756427414470c9ca0906b298168b5f4d9640e62e1b75dd06be664104ed32cfe447fa21f37401712c720a0dca4bb1bc20f3fa3103cad336bde20b16f73948e6b80dda0a528db536a958868c3870ecddcfb02dfb3cb4d22e2ad49a4b9f78c90ff6c7e10e301b3fb36fe859a94c30084660665741c14ff60d0535013fcf439840ecad82fc9278e4ace68ba95e708249056e696e6a61000030000100000cfc00880100030803010001d28cb7e2bb163d5815838bedeca1006dde8551b379cb963c8a2cb42bc360127e3a5cf88ffc851a67414815b875f65d78c39b58d2fb29a1d4e76d50cb6b4a58a11fe2fb7c1b6db7bf7d72f5a1401e381c57fcc76f599cc73f05095d2bd14d9895e4fa1cff21bd760598a734b640102d11bc159c6b2ae73dbfd2741518142584d1056e696e6a6100002e000100000cfc01190030080100000e1068a89268688cd4d8b402056e696e6a6100646e04cf5f76daa775ff98905ded3d2caad68d3198fc161340d558262c7ba7da28e7538a7f32d5a6485e4448037e8edf55759b7059fdc084f1017f790aa7c0d8f0e4af6c9af04e4afd16ce6052c30da59314c9c98075fd32bb77a81f34bea6190631b9d0a4351a764c14152ea217e6271647bf95b0df4c3d7cc00937bec01b65ad1b5209c976a4843e399f173f196a012c0876bc9afa3457d940d6ad7b9d50b3d496836d7342cf3aec75ac4785563e20574ddd2dab1cfb6b5da32508edf7186aa516b0451b221251652ee44353710cbe35928b79fff4293c5e8eff7ab371ce43595e2300305bda0108b911c3ef7d4d15c70d68686fddf28422d5fcbcdb967e84056e696e6a6100002b0001000151800024b4020802c8f816a7a575bdb2f997f682aab2653ba2cb5eddb69b036a30742a33befaf141056e696e6a6100002e0001000151800113002b08010001518068a55650689424c0b569007f4d7bbce2d77380e115f8469a3c6d1d4bd9be1145eeee843332f1d54da134a25f7d259ccfa36a2e833106139ba37bc28651b7717dabfc8c450e889c5d5d6d39d12f1004252fa08692794af4a7f29a94f6611f9b000ba899d90d6a32e91c54e63720811546b251fb265b7f62615391ab330f83a96841f0367347e67522112f63f3efda891ae0f7265ed5b89673f184027cdb9b5e94b16a9b1f99877cc8e078abf246cad1f76a48a34474977dbd89dd3b41f381df89a82e2939aeb06830f656253e4e347cd04ee6dba0c8377e818f919f80a7e6aefa0f8196d04845bc26b498b0115022ff75e363711e55337de505e50df69b840699160467516d15e8235aa4cf00003000010002a30001080100030803010001b11b182a464c3adc6535aa59613bda7a61cac86945c20b773095941194f4b9f516e8bd924b1e50e3fe83918b51e54529d4e5a1e45303df8462241d5e05979979ae5bf9c6c598c08a496e17f3bd3732d5aebe62667b61db1bbe178f27ac99408165a230d6aee78348e6c67789541f845b2ada96667f8dd16ae44f9e260c4a138b3bb1015965ebe609434a06464bd7d29bac47c3017e83c0f89bca1a9e3bdd0813715f3484292df589bc632e27d37efc02837cb85d770d5bd53a36edc99a8294771aa93cf22406f5506c8cf850ed85c1a475dee5c2d3700b3f5631d903524b849995c20cb407ed411f70b428ae3d642716fe239335aa961a752e67fb6dca0bf72900003000010002a30001080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d8700003000010002a30001080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b500003000010002a30001080100030803010001b6aec4b48567e2925a2d9c4fa4c96e6dddf86215a9bd8dd579c38ccb1199ed1be89946a7f72fc2633909a2792d0eed1b5afb2ee4c78d865a76d6cd9369d999c96af6be0a2274b8f2e9e0a0065bd20257570f08bc14c16f5616426881a83dbce6926e391c138a2ec317efa7349264de2e791c9b7d4a6048ee6eedf27bf1ece398ff0d229f18377cb1f6b98d1228ef217b8146c0c73851b89a6fc37c621ca187e16428a743ffea0072e185ef93e39525cee3ad01e0c94d2e511c8c313322c29ab91631e1856049a36898684c3056e5997473816fb547acb0be6e660bdfa89a5cb28b3669d8625f3f018c7b3b8a4860e774ee8261811ce7f96c461bc162c1a374f300002e00010002a3000113003008000002a30068a66180688ab2004f66007d114bf33e6d20e7588fdfde9a9e2a8ebd5593ce8bc06419e1d1a4afa8766abc1626504ea6243ca5fc9bce55a3f03c0e7eb488409690d84c3beb30f299da007ab69299d0e203c5b44b94328248768089a9b68982650e9ca2d37526307cbd9f06690e58c3c4a1703b1d1193ea0501417944b937b593294e339571eec42a3c700ce075d9c446e5d32bf979396c1c7935f69bd7df2826567fe582a3615d6095368be991b1e5dc39c0af3b0c39e0e353bbcb928e52e886193ac88da0cd8665ea992b642975aa5486f2e6514d0b5086c66ddd58fe8f7a27ecb128211e3ca1bdc4cad91f3cc9b63c526ebaea86075318e33bfc5a53c919e6f01262b24d178eb2cd04b1',
          },
        },
      ],
      pairs: [
        {
          type: '00',
          value: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
        },
        {
          type: '35',
          value: '2773696d706c6540646e737365635f70726f6f665f74657374732e626974636f696e2e6e696e6a610673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e001110626974636f696e20697320636f6f6c210673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e003736626974636f696e3a3f62633d626331717a7477793678656e337a647474377a3076726761706d6a74667a3861636a6b6670356670376c0673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100002e00010000001e006100100d060000001e68a70b7e68948166d0e207626974636f696e056e696e6a61007e51ba5c43c4d18dc62a54d4647d1fcf2cfa594cd6bfddfe834c7b9bc6f1849490972441ea34283c6c7dbab3ed783deabebb3f1081ade02e57795a85220051bc07626974636f696e056e696e6a6100003000010001614500440100030dff753a27b08c3e48a642b210d6fcc444ff9ed4faf9c1241103db4ed3c19a95c3afbb52c0c02eb392ee048cc9e28ac2d272b1053bdc052bc18d5de05d7710196c07626974636f696e056e696e6a6100003000010001614500440101030df65551925ce6321888e685981823d617fbc10f329bffe4081bf18c2372632a5548010bf62e6556a92722629275e0bd001e3d7837d325a353f6a851c5b965259607626974636f696e056e696e6a6100002e000100016145006100300d0200093a806898c73468863d1c716c07626974636f696e056e696e6a610002fd1bf18c2ebb5ece5e28ca76bf30650695636c55633bccae8179c2d1ee7b97e78d188e08ffc869a8f67847bf557516ac12465ebea1acc281d6d636fdab612007626974636f696e056e696e6a6100002b000100000cfc0024716c0d023f7ad5a303e9c1cd1474b8df2ae56f3f82da8637ca55db4d9a2bb85960ca698e07626974636f696e056e696e6a6100002b000100000cfc0024768a0d02ce46a9aff9a06e789c1bdfe250b0ef6ba8d39a53b2a3427c551f5ad375e059b607626974636f696e056e696e6a6100002e000100000cfc0099002b080200000e1068a89268688cd4d892dc056e696e6a61004d88897d7d5f5d920ca436e81ee67b1bb22f1a96309693454ab9d0b06434794162cc42846a4b51a40475a5b44e940c04dd1ac2c902a190ca2251ae89184520b0f3f22c12c51403d0a6e1cd95792e8f6f5036cd2d50dbdfa5eba3b2ee70ff78d40dc2eba2cc899af26954a55e5b5d344d478cabd9423418495caee45c550b1144056e696e6a61000030000100000cfc0088010003080301000197edb59d4f181e2761dd8d0465854339afc71fd89e47155981ddd175cdce79477552aeaf7b5a08fc4ac6025555f60582f2060e630edfb35b9c7cc30990fb9c3dc9f2fd036c962f67b94c9670d4ceaacd77973bca82ab7c9615f7e4320dda5b6d74dec673017c6fa448b5542a804e08ac873c509c1945ff734c320491e4b18e6d056e696e6a61000030000100000cfc01080101030803010001c71e4c9dc49249a27b3ef42fcb8d56b4c3ac76715c7ad01c41d0d432590d15c3c62cee4b2d29ac35f2d72c9b32a70a0243cbd08aeebc9f6f1e0e63d9e1cdfe133c455a82435c0780b750012c942f7ed5b662eec8d9ae885a58993fa78d7561fedcd11d9e1c171acb02d0025837ba61a3c0a6756427414470c9ca0906b298168b5f4d9640e62e1b75dd06be664104ed32cfe447fa21f37401712c720a0dca4bb1bc20f3fa3103cad336bde20b16f73948e6b80dda0a528db536a958868c3870ecddcfb02dfb3cb4d22e2ad49a4b9f78c90ff6c7e10e301b3fb36fe859a94c30084660665741c14ff60d0535013fcf439840ecad82fc9278e4ace68ba95e708249056e696e6a61000030000100000cfc00880100030803010001d28cb7e2bb163d5815838bedeca1006dde8551b379cb963c8a2cb42bc360127e3a5cf88ffc851a67414815b875f65d78c39b58d2fb29a1d4e76d50cb6b4a58a11fe2fb7c1b6db7bf7d72f5a1401e381c57fcc76f599cc73f05095d2bd14d9895e4fa1cff21bd760598a734b640102d11bc159c6b2ae73dbfd2741518142584d1056e696e6a6100002e000100000cfc01190030080100000e1068a89268688cd4d8b402056e696e6a6100646e04cf5f76daa775ff98905ded3d2caad68d3198fc161340d558262c7ba7da28e7538a7f32d5a6485e4448037e8edf55759b7059fdc084f1017f790aa7c0d8f0e4af6c9af04e4afd16ce6052c30da59314c9c98075fd32bb77a81f34bea6190631b9d0a4351a764c14152ea217e6271647bf95b0df4c3d7cc00937bec01b65ad1b5209c976a4843e399f173f196a012c0876bc9afa3457d940d6ad7b9d50b3d496836d7342cf3aec75ac4785563e20574ddd2dab1cfb6b5da32508edf7186aa516b0451b221251652ee44353710cbe35928b79fff4293c5e8eff7ab371ce43595e2300305bda0108b911c3ef7d4d15c70d68686fddf28422d5fcbcdb967e84056e696e6a6100002b0001000151800024b4020802c8f816a7a575bdb2f997f682aab2653ba2cb5eddb69b036a30742a33befaf141056e696e6a6100002e0001000151800113002b08010001518068a55650689424c0b569007f4d7bbce2d77380e115f8469a3c6d1d4bd9be1145eeee843332f1d54da134a25f7d259ccfa36a2e833106139ba37bc28651b7717dabfc8c450e889c5d5d6d39d12f1004252fa08692794af4a7f29a94f6611f9b000ba899d90d6a32e91c54e63720811546b251fb265b7f62615391ab330f83a96841f0367347e67522112f63f3efda891ae0f7265ed5b89673f184027cdb9b5e94b16a9b1f99877cc8e078abf246cad1f76a48a34474977dbd89dd3b41f381df89a82e2939aeb06830f656253e4e347cd04ee6dba0c8377e818f919f80a7e6aefa0f8196d04845bc26b498b0115022ff75e363711e55337de505e50df69b840699160467516d15e8235aa4cf00003000010002a30001080100030803010001b11b182a464c3adc6535aa59613bda7a61cac86945c20b773095941194f4b9f516e8bd924b1e50e3fe83918b51e54529d4e5a1e45303df8462241d5e05979979ae5bf9c6c598c08a496e17f3bd3732d5aebe62667b61db1bbe178f27ac99408165a230d6aee78348e6c67789541f845b2ada96667f8dd16ae44f9e260c4a138b3bb1015965ebe609434a06464bd7d29bac47c3017e83c0f89bca1a9e3bdd0813715f3484292df589bc632e27d37efc02837cb85d770d5bd53a36edc99a8294771aa93cf22406f5506c8cf850ed85c1a475dee5c2d3700b3f5631d903524b849995c20cb407ed411f70b428ae3d642716fe239335aa961a752e67fb6dca0bf72900003000010002a30001080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d8700003000010002a30001080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b500003000010002a30001080100030803010001b6aec4b48567e2925a2d9c4fa4c96e6dddf86215a9bd8dd579c38ccb1199ed1be89946a7f72fc2633909a2792d0eed1b5afb2ee4c78d865a76d6cd9369d999c96af6be0a2274b8f2e9e0a0065bd20257570f08bc14c16f5616426881a83dbce6926e391c138a2ec317efa7349264de2e791c9b7d4a6048ee6eedf27bf1ece398ff0d229f18377cb1f6b98d1228ef217b8146c0c73851b89a6fc37c621ca187e16428a743ffea0072e185ef93e39525cee3ad01e0c94d2e511c8c313322c29ab91631e1856049a36898684c3056e5997473816fb547acb0be6e660bdfa89a5cb28b3669d8625f3f018c7b3b8a4860e774ee8261811ce7f96c461bc162c1a374f300002e00010002a3000113003008000002a30068a66180688ab2004f66007d114bf33e6d20e7588fdfde9a9e2a8ebd5593ce8bc06419e1d1a4afa8766abc1626504ea6243ca5fc9bce55a3f03c0e7eb488409690d84c3beb30f299da007ab69299d0e203c5b44b94328248768089a9b68982650e9ca2d37526307cbd9f06690e58c3c4a1703b1d1193ea0501417944b937b593294e339571eec42a3c700ce075d9c446e5d32bf979396c1c7935f69bd7df2826567fe582a3615d6095368be991b1e5dc39c0af3b0c39e0e353bbcb928e52e886193ac88da0cd8665ea992b642975aa5486f2e6514d0b5086c66ddd58fe8f7a27ecb128211e3ca1bdc4cad91f3cc9b63c526ebaea86075318e33bfc5a53c919e6f01262b24d178eb2cd04b1',
        },
      ],
      unsigned_transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c000000000000160014555555555555555555555555555555555555555500000000',
    },
  },
  a_bip353_dnssec_proof_key_with_key_data_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000000235aafd440e2773696d706c6540646e737365635f70726f6f665f74657374732e626974636f696e2e6e696e6a610673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e001110626974636f696e20697320636f6f6c210673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e003736626974636f696e3a3f62633d626331717a7477793678656e337a647474377a3076726761706d6a74667a3861636a6b6670356670376c0673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100002e00010000001e006100100d060000001e68a70b7e68948166d0e207626974636f696e056e696e6a61007e51ba5c43c4d18dc62a54d4647d1fcf2cfa594cd6bfddfe834c7b9bc6f1849490972441ea34283c6c7dbab3ed783deabebb3f1081ade02e57795a85220051bc07626974636f696e056e696e6a6100003000010001614500440100030dff753a27b08c3e48a642b210d6fcc444ff9ed4faf9c1241103db4ed3c19a95c3afbb52c0c02eb392ee048cc9e28ac2d272b1053bdc052bc18d5de05d7710196c07626974636f696e056e696e6a6100003000010001614500440101030df65551925ce6321888e685981823d617fbc10f329bffe4081bf18c2372632a5548010bf62e6556a92722629275e0bd001e3d7837d325a353f6a851c5b965259607626974636f696e056e696e6a6100002e000100016145006100300d0200093a806898c73468863d1c716c07626974636f696e056e696e6a610002fd1bf18c2ebb5ece5e28ca76bf30650695636c55633bccae8179c2d1ee7b97e78d188e08ffc869a8f67847bf557516ac12465ebea1acc281d6d636fdab612007626974636f696e056e696e6a6100002b000100000cfc0024716c0d023f7ad5a303e9c1cd1474b8df2ae56f3f82da8637ca55db4d9a2bb85960ca698e07626974636f696e056e696e6a6100002b000100000cfc0024768a0d02ce46a9aff9a06e789c1bdfe250b0ef6ba8d39a53b2a3427c551f5ad375e059b607626974636f696e056e696e6a6100002e000100000cfc0099002b080200000e1068a89268688cd4d892dc056e696e6a61004d88897d7d5f5d920ca436e81ee67b1bb22f1a96309693454ab9d0b06434794162cc42846a4b51a40475a5b44e940c04dd1ac2c902a190ca2251ae89184520b0f3f22c12c51403d0a6e1cd95792e8f6f5036cd2d50dbdfa5eba3b2ee70ff78d40dc2eba2cc899af26954a55e5b5d344d478cabd9423418495caee45c550b1144056e696e6a61000030000100000cfc0088010003080301000197edb59d4f181e2761dd8d0465854339afc71fd89e47155981ddd175cdce79477552aeaf7b5a08fc4ac6025555f60582f2060e630edfb35b9c7cc30990fb9c3dc9f2fd036c962f67b94c9670d4ceaacd77973bca82ab7c9615f7e4320dda5b6d74dec673017c6fa448b5542a804e08ac873c509c1945ff734c320491e4b18e6d056e696e6a61000030000100000cfc01080101030803010001c71e4c9dc49249a27b3ef42fcb8d56b4c3ac76715c7ad01c41d0d432590d15c3c62cee4b2d29ac35f2d72c9b32a70a0243cbd08aeebc9f6f1e0e63d9e1cdfe133c455a82435c0780b750012c942f7ed5b662eec8d9ae885a58993fa78d7561fedcd11d9e1c171acb02d0025837ba61a3c0a6756427414470c9ca0906b298168b5f4d9640e62e1b75dd06be664104ed32cfe447fa21f37401712c720a0dca4bb1bc20f3fa3103cad336bde20b16f73948e6b80dda0a528db536a958868c3870ecddcfb02dfb3cb4d22e2ad49a4b9f78c90ff6c7e10e301b3fb36fe859a94c30084660665741c14ff60d0535013fcf439840ecad82fc9278e4ace68ba95e708249056e696e6a61000030000100000cfc00880100030803010001d28cb7e2bb163d5815838bedeca1006dde8551b379cb963c8a2cb42bc360127e3a5cf88ffc851a67414815b875f65d78c39b58d2fb29a1d4e76d50cb6b4a58a11fe2fb7c1b6db7bf7d72f5a1401e381c57fcc76f599cc73f05095d2bd14d9895e4fa1cff21bd760598a734b640102d11bc159c6b2ae73dbfd2741518142584d1056e696e6a6100002e000100000cfc01190030080100000e1068a89268688cd4d8b402056e696e6a6100646e04cf5f76daa775ff98905ded3d2caad68d3198fc161340d558262c7ba7da28e7538a7f32d5a6485e4448037e8edf55759b7059fdc084f1017f790aa7c0d8f0e4af6c9af04e4afd16ce6052c30da59314c9c98075fd32bb77a81f34bea6190631b9d0a4351a764c14152ea217e6271647bf95b0df4c3d7cc00937bec01b65ad1b5209c976a4843e399f173f196a012c0876bc9afa3457d940d6ad7b9d50b3d496836d7342cf3aec75ac4785563e20574ddd2dab1cfb6b5da32508edf7186aa516b0451b221251652ee44353710cbe35928b79fff4293c5e8eff7ab371ce43595e2300305bda0108b911c3ef7d4d15c70d68686fddf28422d5fcbcdb967e84056e696e6a6100002b0001000151800024b4020802c8f816a7a575bdb2f997f682aab2653ba2cb5eddb69b036a30742a33befaf141056e696e6a6100002e0001000151800113002b08010001518068a55650689424c0b569007f4d7bbce2d77380e115f8469a3c6d1d4bd9be1145eeee843332f1d54da134a25f7d259ccfa36a2e833106139ba37bc28651b7717dabfc8c450e889c5d5d6d39d12f1004252fa08692794af4a7f29a94f6611f9b000ba899d90d6a32e91c54e63720811546b251fb265b7f62615391ab330f83a96841f0367347e67522112f63f3efda891ae0f7265ed5b89673f184027cdb9b5e94b16a9b1f99877cc8e078abf246cad1f76a48a34474977dbd89dd3b41f381df89a82e2939aeb06830f656253e4e347cd04ee6dba0c8377e818f919f80a7e6aefa0f8196d04845bc26b498b0115022ff75e363711e55337de505e50df69b840699160467516d15e8235aa4cf00003000010002a30001080100030803010001b11b182a464c3adc6535aa59613bda7a61cac86945c20b773095941194f4b9f516e8bd924b1e50e3fe83918b51e54529d4e5a1e45303df8462241d5e05979979ae5bf9c6c598c08a496e17f3bd3732d5aebe62667b61db1bbe178f27ac99408165a230d6aee78348e6c67789541f845b2ada96667f8dd16ae44f9e260c4a138b3bb1015965ebe609434a06464bd7d29bac47c3017e83c0f89bca1a9e3bdd0813715f3484292df589bc632e27d37efc02837cb85d770d5bd53a36edc99a8294771aa93cf22406f5506c8cf850ed85c1a475dee5c2d3700b3f5631d903524b849995c20cb407ed411f70b428ae3d642716fe239335aa961a752e67fb6dca0bf72900003000010002a30001080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d8700003000010002a30001080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b500003000010002a30001080100030803010001b6aec4b48567e2925a2d9c4fa4c96e6dddf86215a9bd8dd579c38ccb1199ed1be89946a7f72fc2633909a2792d0eed1b5afb2ee4c78d865a76d6cd9369d999c96af6be0a2274b8f2e9e0a0065bd20257570f08bc14c16f5616426881a83dbce6926e391c138a2ec317efa7349264de2e791c9b7d4a6048ee6eedf27bf1ece398ff0d229f18377cb1f6b98d1228ef217b8146c0c73851b89a6fc37c621ca187e16428a743ffea0072e185ef93e39525cee3ad01e0c94d2e511c8c313322c29ab91631e1856049a36898684c3056e5997473816fb547acb0be6e660bdfa89a5cb28b3669d8625f3f018c7b3b8a4860e774ee8261811ce7f96c461bc162c1a374f300002e00010002a3000113003008000002a30068a66180688ab2004f66007d114bf33e6d20e7588fdfde9a9e2a8ebd5593ce8bc06419e1d1a4afa8766abc1626504ea6243ca5fc9bce55a3f03c0e7eb488409690d84c3beb30f299da007ab69299d0e203c5b44b94328248768089a9b68982650e9ca2d37526307cbd9f06690e58c3c4a1703b1d1193ea0501417944b937b593294e339571eec42a3c700ce075d9c446e5d32bf979396c1c7935f69bd7df2826567fe582a3615d6095368be991b1e5dc39c0af3b0c39e0e353bbcb928e52e886193ac88da0cd8665ea992b642975aa5486f2e6514d0b5086c66ddd58fe8f7a27ecb128211e3ca1bdc4cad91f3cc9b63c526ebaea86075318e33bfc5a53c919e6f01262b24d178eb2cd04b100',
    },
    err: 'InvalidOutputDnssecProofTypeKey',
    msg: 'A BIP 353 DNSSEC proof key with key data is rejected',
  },
  a_bip353_dnssec_proof_with_an_invalid_name_is_rejected: {
    args: {
      psbt: '70736274ff010052020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01409c00000000000016001455555555555555555555555555555555555555550000000000000135fd200e036162630673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e001110626974636f696e20697320636f6f6c210673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100001000010000001e003736626974636f696e3a3f62633d626331717a7477793678656e337a647474377a3076726761706d6a74667a3861636a6b6670356670376c0673696d706c650475736572105f626974636f696e2d7061796d656e7412646e737365635f70726f6f665f746573747307626974636f696e056e696e6a6100002e00010000001e006100100d060000001e68a70b7e68948166d0e207626974636f696e056e696e6a61007e51ba5c43c4d18dc62a54d4647d1fcf2cfa594cd6bfddfe834c7b9bc6f1849490972441ea34283c6c7dbab3ed783deabebb3f1081ade02e57795a85220051bc07626974636f696e056e696e6a6100003000010001614500440100030dff753a27b08c3e48a642b210d6fcc444ff9ed4faf9c1241103db4ed3c19a95c3afbb52c0c02eb392ee048cc9e28ac2d272b1053bdc052bc18d5de05d7710196c07626974636f696e056e696e6a6100003000010001614500440101030df65551925ce6321888e685981823d617fbc10f329bffe4081bf18c2372632a5548010bf62e6556a92722629275e0bd001e3d7837d325a353f6a851c5b965259607626974636f696e056e696e6a6100002e000100016145006100300d0200093a806898c73468863d1c716c07626974636f696e056e696e6a610002fd1bf18c2ebb5ece5e28ca76bf30650695636c55633bccae8179c2d1ee7b97e78d188e08ffc869a8f67847bf557516ac12465ebea1acc281d6d636fdab612007626974636f696e056e696e6a6100002b000100000cfc0024716c0d023f7ad5a303e9c1cd1474b8df2ae56f3f82da8637ca55db4d9a2bb85960ca698e07626974636f696e056e696e6a6100002b000100000cfc0024768a0d02ce46a9aff9a06e789c1bdfe250b0ef6ba8d39a53b2a3427c551f5ad375e059b607626974636f696e056e696e6a6100002e000100000cfc0099002b080200000e1068a89268688cd4d892dc056e696e6a61004d88897d7d5f5d920ca436e81ee67b1bb22f1a96309693454ab9d0b06434794162cc42846a4b51a40475a5b44e940c04dd1ac2c902a190ca2251ae89184520b0f3f22c12c51403d0a6e1cd95792e8f6f5036cd2d50dbdfa5eba3b2ee70ff78d40dc2eba2cc899af26954a55e5b5d344d478cabd9423418495caee45c550b1144056e696e6a61000030000100000cfc0088010003080301000197edb59d4f181e2761dd8d0465854339afc71fd89e47155981ddd175cdce79477552aeaf7b5a08fc4ac6025555f60582f2060e630edfb35b9c7cc30990fb9c3dc9f2fd036c962f67b94c9670d4ceaacd77973bca82ab7c9615f7e4320dda5b6d74dec673017c6fa448b5542a804e08ac873c509c1945ff734c320491e4b18e6d056e696e6a61000030000100000cfc01080101030803010001c71e4c9dc49249a27b3ef42fcb8d56b4c3ac76715c7ad01c41d0d432590d15c3c62cee4b2d29ac35f2d72c9b32a70a0243cbd08aeebc9f6f1e0e63d9e1cdfe133c455a82435c0780b750012c942f7ed5b662eec8d9ae885a58993fa78d7561fedcd11d9e1c171acb02d0025837ba61a3c0a6756427414470c9ca0906b298168b5f4d9640e62e1b75dd06be664104ed32cfe447fa21f37401712c720a0dca4bb1bc20f3fa3103cad336bde20b16f73948e6b80dda0a528db536a958868c3870ecddcfb02dfb3cb4d22e2ad49a4b9f78c90ff6c7e10e301b3fb36fe859a94c30084660665741c14ff60d0535013fcf439840ecad82fc9278e4ace68ba95e708249056e696e6a61000030000100000cfc00880100030803010001d28cb7e2bb163d5815838bedeca1006dde8551b379cb963c8a2cb42bc360127e3a5cf88ffc851a67414815b875f65d78c39b58d2fb29a1d4e76d50cb6b4a58a11fe2fb7c1b6db7bf7d72f5a1401e381c57fcc76f599cc73f05095d2bd14d9895e4fa1cff21bd760598a734b640102d11bc159c6b2ae73dbfd2741518142584d1056e696e6a6100002e000100000cfc01190030080100000e1068a89268688cd4d8b402056e696e6a6100646e04cf5f76daa775ff98905ded3d2caad68d3198fc161340d558262c7ba7da28e7538a7f32d5a6485e4448037e8edf55759b7059fdc084f1017f790aa7c0d8f0e4af6c9af04e4afd16ce6052c30da59314c9c98075fd32bb77a81f34bea6190631b9d0a4351a764c14152ea217e6271647bf95b0df4c3d7cc00937bec01b65ad1b5209c976a4843e399f173f196a012c0876bc9afa3457d940d6ad7b9d50b3d496836d7342cf3aec75ac4785563e20574ddd2dab1cfb6b5da32508edf7186aa516b0451b221251652ee44353710cbe35928b79fff4293c5e8eff7ab371ce43595e2300305bda0108b911c3ef7d4d15c70d68686fddf28422d5fcbcdb967e84056e696e6a6100002b0001000151800024b4020802c8f816a7a575bdb2f997f682aab2653ba2cb5eddb69b036a30742a33befaf141056e696e6a6100002e0001000151800113002b08010001518068a55650689424c0b569007f4d7bbce2d77380e115f8469a3c6d1d4bd9be1145eeee843332f1d54da134a25f7d259ccfa36a2e833106139ba37bc28651b7717dabfc8c450e889c5d5d6d39d12f1004252fa08692794af4a7f29a94f6611f9b000ba899d90d6a32e91c54e63720811546b251fb265b7f62615391ab330f83a96841f0367347e67522112f63f3efda891ae0f7265ed5b89673f184027cdb9b5e94b16a9b1f99877cc8e078abf246cad1f76a48a34474977dbd89dd3b41f381df89a82e2939aeb06830f656253e4e347cd04ee6dba0c8377e818f919f80a7e6aefa0f8196d04845bc26b498b0115022ff75e363711e55337de505e50df69b840699160467516d15e8235aa4cf00003000010002a30001080100030803010001b11b182a464c3adc6535aa59613bda7a61cac86945c20b773095941194f4b9f516e8bd924b1e50e3fe83918b51e54529d4e5a1e45303df8462241d5e05979979ae5bf9c6c598c08a496e17f3bd3732d5aebe62667b61db1bbe178f27ac99408165a230d6aee78348e6c67789541f845b2ada96667f8dd16ae44f9e260c4a138b3bb1015965ebe609434a06464bd7d29bac47c3017e83c0f89bca1a9e3bdd0813715f3484292df589bc632e27d37efc02837cb85d770d5bd53a36edc99a8294771aa93cf22406f5506c8cf850ed85c1a475dee5c2d3700b3f5631d903524b849995c20cb407ed411f70b428ae3d642716fe239335aa961a752e67fb6dca0bf72900003000010002a30001080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d8700003000010002a30001080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b500003000010002a30001080100030803010001b6aec4b48567e2925a2d9c4fa4c96e6dddf86215a9bd8dd579c38ccb1199ed1be89946a7f72fc2633909a2792d0eed1b5afb2ee4c78d865a76d6cd9369d999c96af6be0a2274b8f2e9e0a0065bd20257570f08bc14c16f5616426881a83dbce6926e391c138a2ec317efa7349264de2e791c9b7d4a6048ee6eedf27bf1ece398ff0d229f18377cb1f6b98d1228ef217b8146c0c73851b89a6fc37c621ca187e16428a743ffea0072e185ef93e39525cee3ad01e0c94d2e511c8c313322c29ab91631e1856049a36898684c3056e5997473816fb547acb0be6e660bdfa89a5cb28b3669d8625f3f018c7b3b8a4860e774ee8261811ce7f96c461bc162c1a374f300002e00010002a3000113003008000002a30068a66180688ab2004f66007d114bf33e6d20e7588fdfde9a9e2a8ebd5593ce8bc06419e1d1a4afa8766abc1626504ea6243ca5fc9bce55a3f03c0e7eb488409690d84c3beb30f299da007ab69299d0e203c5b44b94328248768089a9b68982650e9ca2d37526307cbd9f06690e58c3c4a1703b1d1193ea0501417944b937b593294e339571eec42a3c700ce075d9c446e5d32bf979396c1c7935f69bd7df2826567fe582a3615d6095368be991b1e5dc39c0af3b0c39e0e353bbcb928e52e886193ac88da0cd8665ea992b642975aa5486f2e6514d0b5086c66ddd58fe8f7a27ecb128211e3ca1bdc4cad91f3cc9b63c526ebaea86075318e33bfc5a53c919e6f01262b24d178eb2cd04b100',
    },
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A BIP 353 DNSSEC proof with an invalid name is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => decodePsbt(args), new Error(err), 'Got expected error');

      return;
    }

    const res = JSON.parse(JSON.stringify(decodePsbt(args)));

    strictSame(res, result, 'Got expected result');

    return;
  });
});
