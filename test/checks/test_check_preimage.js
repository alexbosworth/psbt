const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkPreimage = require('./../../checks/check_preimage');

// Test scenarios
const tests = {
  a_preimage_that_hashes_to_its_key_is_accepted: {
    args: {
      hash: Buffer.from('f291ba5015df348c80853fa5bb0f7946f5c9e1b3', 'hex'),
      preimage: Buffer.from('01', 'hex'),
      type: '0a',
    },
    msg: 'A preimage that hashes to its key is accepted',
    result: undefined,
  },
  a_hash_of_the_wrong_length_for_its_type_is_rejected: {
    args: {
      hash: Buffer.from('', 'hex'),
      preimage: Buffer.from('707265696d616765', 'hex'),
      type: '0b',
    },
    err: 'UnexpectedHashLengthForPreimage',
    msg: 'A hash of the wrong length for its type is rejected',
  },
  a_preimage_that_does_not_hash_to_its_key_is_rejected: {
    args: {
      hash: Buffer.from('107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f', 'hex'),
      preimage: Buffer.from('707265696d616765', 'hex'),
      type: '0d',
    },
    err: 'ExpectedPreimageMatchingHash',
    msg: 'A preimage that does not hash to its key is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => checkPreimage(args), new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(checkPreimage(args), result, 'Got expected result');

    return;
  });
});
