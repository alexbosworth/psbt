const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const readCompactSize = require('./../../transactions/read_compact_size');

// Test scenarios
const tests = {
  a_number_that_fits_in_fewer_bytes_is_rejected: {
    args: {
      encoded: Buffer.from('fd0100', 'hex'),
    },
    err: 'ExpectedMinimallyEncodedCompactSizeNumber',
    msg: 'A number that fits in fewer bytes is rejected',
  },
  a_one_byte_number_is_read: {
    args: {
      encoded: Buffer.from('00', 'hex'),
    },
    msg: 'A one byte number is read',
    result: {
      bytes: 1,
      number: BigInt(0),
    },
  },
  a_size_prefix_without_its_number_is_rejected: {
    args: {
      encoded: Buffer.from('fd', 'hex'),
    },
    err: 'ExpectedCompactSizeNumber',
    msg: 'A size prefix without its number is rejected',
  },
  a_three_byte_number_is_read: {
    args: {
      encoded: Buffer.from('fdfd00aa', 'hex'),
    },
    msg: 'A three byte number is read',
    result: {
      bytes: 3,
      number: BigInt(253),
    },
  },
  a_start_past_the_end_of_the_bytes_is_rejected: {
    args: {
      encoded: Buffer.from('fc', 'hex'),
      start: 1,
    },
    err: 'ExpectedCompactSizeNumber',
    msg: 'A start past the end of the bytes is rejected',
  },
  a_five_byte_number_is_read: {
    args: {
      encoded: Buffer.from('fe00000100', 'hex'),
    },
    msg: 'A five byte number is read',
    result: {
      bytes: 5,
      number: BigInt(65536),
    },
  },
  a_nine_byte_number_is_read: {
    args: {
      encoded: Buffer.from('ff0000000001000000', 'hex'),
    },
    msg: 'A nine byte number is read',
    result: {
      bytes: 9,
      number: BigInt(4294967296),
    },
  },
  a_number_is_read_from_a_start_offset: {
    args: {
      encoded: Buffer.from('aa05', 'hex'),
      start: 1,
    },
    msg: 'A number is read from a start offset',
    result: {
      bytes: 1,
      number: BigInt(5),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => readCompactSize(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(readCompactSize(args), result, 'Got expected result');

    return;
  });
});
