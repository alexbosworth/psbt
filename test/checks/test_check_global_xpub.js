const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkGlobalXpub = require('./../../checks/check_global_xpub');

// Test scenarios
const tests = {
  a_master_extended_public_key_with_its_fingerprint_is_accepted: {
    args: {
      value: Buffer.from('d90c6a4f', 'hex'),
      xpub: Buffer.from('043587cf0000000000000000001b7b7ddcd9b3a9dc2589f063b560519c5ac7624a0c766ae2486d6cef83e267c203dfee30349d7c7cf78c0ec4517bd893028a6c2a880341fc4b98be8a823d3bc527', 'hex'),
    },
    msg: 'A master extended public key with its fingerprint is accepted',
    result: undefined,
  },
  a_master_extended_key_with_a_parent_fingerprint_is_rejected: {
    args: {
      value: Buffer.from('d90c6a4f', 'hex'),
      xpub: Buffer.from('0488b21e00d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    err: 'UnexpectedParentForMasterGlobalXpub',
    msg: 'A master extended key with a parent fingerprint is rejected',
  },
  an_extended_key_that_is_too_short_is_rejected: {
    args: {
      value: Buffer.from('d90c6a4f00000080', 'hex'),
      xpub: Buffer.from('0488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817', 'hex'),
    },
    err: 'ExpectedSerializedExtendedPublicKeyForGlobalXpub',
    msg: 'An extended key that is too short is rejected',
  },
  an_extended_key_with_an_invalid_public_key_is_rejected: {
    args: {
      value: Buffer.from('d90c6a4f00000080', 'hex'),
      xpub: Buffer.from('0488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'hex'),
    },
    err: 'InvalidPublicKeyForGlobalXpub',
    msg: 'An extended key with an invalid public key is rejected',
  },
  a_path_longer_than_the_depth_of_the_extended_key_is_rejected: {
    args: {
      value: Buffer.from('d90c6a4f0000008000000080', 'hex'),
      xpub: Buffer.from('0488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    err: 'UnexpectedPathLengthForGlobalXpubDepth',
    msg: 'A path longer than the depth of the extended key is rejected',
  },
  a_value_shorter_than_a_fingerprint_is_rejected: {
    args: {
      value: Buffer.from('d90c', 'hex'),
      xpub: Buffer.from('0488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    err: 'ExpectedFingerprintInBip32Derivation',
    msg: 'A value shorter than a fingerprint is rejected',
  },
  a_value_with_a_partial_path_element_is_rejected: {
    args: {
      value: Buffer.from('d90c6a4f000000', 'hex'),
      xpub: Buffer.from('0488b21e01d90c6a4f80000000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    },
    err: 'ExpectedCompletePathElementsInBip32Derivation',
    msg: 'A value with a partial path element is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => checkGlobalXpub(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(checkGlobalXpub(args), result, 'Got expected result');

    return;
  });
});
