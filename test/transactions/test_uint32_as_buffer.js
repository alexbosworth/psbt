const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const uint32AsBuffer = require('./../../transactions/uint32_as_buffer');

// Test scenarios
const tests = {
  zero_is_four_zero_bytes: {
    args: {
      number: 0,
    },
    msg: 'Zero is four zero bytes',
    result: Buffer.from('00000000', 'hex'),
  },
  one_is_encoded_little_endian: {
    args: {
      number: 1,
    },
    msg: 'One is encoded little endian',
    result: Buffer.from('01000000', 'hex'),
  },
  the_largest_number_is_four_bytes_of_ones: {
    args: {
      number: 4294967295,
    },
    msg: 'The largest number is four bytes of ones',
    result: Buffer.from('ffffffff', 'hex'),
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(uint32AsBuffer(args), result, 'Got expected result');

    return;
  });
});
