const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const taprootBip32 = require('./../../bip32/taproot_bip32');

// Test scenarios
const tests = {
  a_taproot_derivation_with_a_leaf_hash_and_no_path_is_decoded: {
    args: {
      type: '160b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4',
      value: '01b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c2680dd6e',
    },
    msg: 'A taproot derivation with a leaf hash and no path is decoded',
    result: {
      fingerprint: '2680dd6e',
      leaf_hashes: [
        'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c',
      ],
      path: undefined,
      public_key: '0b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4',
    },
  },
  more_leaf_hashes_than_the_value_holds_are_rejected: {
    args: {
      type: '0750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
      value: 'fe40420f00d90c6a4f',
    },
    err: 'UnexpectedLeafHashesCountForTaprootDerivation',
    msg: 'More leaf hashes than the value holds are rejected',
  },
  a_key_type_with_a_compressed_key_instead_of_x_only_is_rejected: {
    args: {
      type: '1602fe349064c98d6e2a853fa3c9b12bd8b304a19c195c60efa7ee2393046d3fa232',
      value: '00772b2da75600008001000080000000800100000000000000',
    },
    err: 'ExpectedTypeNumberAndXOnlyPublicKeyInKeyType',
    msg: 'A key type with a compressed key instead of x only is rejected',
  },
  a_taproot_derivation_shorter_than_a_fingerprint_is_rejected: {
    args: {
      type: '0750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
      value: '00aabb',
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A taproot derivation shorter than a fingerprint is rejected',
  },
  a_taproot_derivation_with_a_partial_path_element_is_rejected: {
    args: {
      type: '0750929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
      value: '00d90c6a4f5600',
    },
    err: 'ExpectedCompletePathElementsInBip32Derivation',
    msg: 'A taproot derivation with a partial path element is rejected',
  },
  a_taproot_derivation_with_a_path_and_no_leaf_hashes_is_decoded: {
    args: {
      type: '168dd96ab858b259c518218c014a46eb4e6ac899e51c675ef774fbb68a8799ce2f',
      value: '002680dd6e0100000002000000',
    },
    msg: 'A taproot derivation with a path and no leaf hashes is decoded',
    result: {
      fingerprint: '2680dd6e',
      leaf_hashes: [],
      path: 'm/1/2',
      public_key: '8dd96ab858b259c518218c014a46eb4e6ac899e51c675ef774fbb68a8799ce2f',
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => taprootBip32(args), new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(taprootBip32(args), result, 'Got expected result');

    return;
  });
});
