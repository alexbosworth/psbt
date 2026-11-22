const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const fromDer = require('./../../signatures/from_der');

// Test scenarios
const tests = {
  a_short_number_is_padded_to_32_bytes: {
    args: {
      x: Buffer.from('0102', 'hex'),
    },
    msg: 'A short number is padded to 32 bytes',
    result: Buffer.from('0000000000000000000000000000000000000000000000000000000000000102', 'hex'),
  },
  a_leading_zero_byte_is_removed: {
    args: {
      x: Buffer.from('00f61038b308dc1da865a34852746f015772934208c6d24454393cd99bdf221777', 'hex'),
    },
    msg: 'A leading zero byte is removed',
    result: Buffer.from('f61038b308dc1da865a34852746f015772934208c6d24454393cd99bdf221777', 'hex'),
  },
  a_33_byte_number_without_a_leading_zero_is_rejected: {
    args: {
      x: Buffer.from('011111111111111111111111111111111111111111111111111111111111111111', 'hex'),
    },
    err: 'UnexpectedOversizedNumberInSignature',
    msg: 'A 33 byte number without a leading zero is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => fromDer(args), new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(fromDer(args), result, 'Got expected result');

    return;
  });
});
