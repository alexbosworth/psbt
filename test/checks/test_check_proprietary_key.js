const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkProprietaryKey = require('./../../checks/check_proprietary_key');

// Test scenarios
const tests = {
  a_proprietary_key_with_an_identifier_and_subtype_is_accepted: {
    args: {
      key: Buffer.from('fc0000', 'hex'),
    },
    msg: 'A proprietary key with an identifier and subtype is accepted',
    result: undefined,
  },
  a_proprietary_key_without_an_identifier_is_rejected: {
    args: {
      key: Buffer.from('fc', 'hex'),
    },
    err: 'ExpectedIdentifierInProprietaryKey',
    msg: 'A proprietary key without an identifier is rejected',
  },
  a_proprietary_key_with_a_short_identifier_is_rejected: {
    args: {
      key: Buffer.from('fc057073', 'hex'),
    },
    err: 'ExpectedIdentifierInProprietaryKey',
    msg: 'A proprietary key with a short identifier is rejected',
  },
  a_proprietary_key_without_a_subtype_is_rejected: {
    args: {
      key: Buffer.from('fc057073627478', 'hex'),
    },
    err: 'ExpectedSubtypeInProprietaryKey',
    msg: 'A proprietary key without a subtype is rejected',
  },
  a_proprietary_key_subtype_above_the_size_limit_is_rejected: {
    args: {
      key: Buffer.from('fc00fe01000002', 'hex'),
    },
    err: 'ExpectedProprietaryKeySubtypeWithinSizeLimit',
    msg: 'A proprietary key subtype above the size limit is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => checkProprietaryKey(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(checkProprietaryKey(args), result, 'Got expected result');

    return;
  });
});
