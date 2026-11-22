const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const derEncode = require('./../../signatures/der_encode');

// Test scenarios
const tests = {
  a_number_with_leading_zero_bytes_is_encoded_without_them: {
    args: {
      point: '0000000000000000000000000000000000000000000000000000000000000102',
    },
    msg: 'A number with leading zero bytes is encoded without them',
    result: Buffer.from('0102', 'hex'),
  },
  a_number_with_a_high_bit_gets_a_leading_zero_byte: {
    args: {
      point: 'ffe2f26cd90d6b04ce4a9a4c1c5d61db08e2c04d1c72c17f3546c6dfcfb17a45',
    },
    msg: 'A number with a high bit gets a leading zero byte',
    result: Buffer.from('00ffe2f26cd90d6b04ce4a9a4c1c5d61db08e2c04d1c72c17f3546c6dfcfb17a45', 'hex'),
  },
  zero_is_encoded_as_one_zero_byte: {
    args: {
      point: '0000000000000000000000000000000000000000000000000000000000000000',
    },
    msg: 'Zero is encoded as one zero byte',
    result: Buffer.from('00', 'hex'),
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(derEncode(args), result, 'Got expected result');

    return;
  });
});
