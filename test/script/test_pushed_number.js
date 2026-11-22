const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const pushedNumber = require('./../../script/pushed_number');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');

// Test scenarios
const tests = {
  one_is_pushed_with_its_own_opcode: {
    args: {script: '51'},
    msg: 'One is pushed with OP_1',
    result: {number: 1},
  },
  sixteen_is_pushed_with_its_own_opcode: {
    args: {script: '60'},
    msg: 'Sixteen is pushed with OP_16',
    result: {number: 16},
  },
  zero_is_not_a_positive_number: {
    args: {script: '00'},
    msg: 'Zero is not a positive number',
    result: {},
  },
  negative_one_is_not_a_positive_number: {
    args: {script: '4f'},
    msg: 'Negative one is not a positive number',
    result: {},
  },
  seventeen_is_pushed_as_a_byte: {
    args: {script: '0111'},
    msg: 'Seventeen is pushed as one byte',
    result: {number: 17},
  },
  a_small_number_pushed_as_a_byte_is_not_decoded: {
    args: {script: '0110'},
    msg: 'A number up to 16 that is pushed as a byte is not decoded',
    result: {},
  },
  a_byte_with_the_sign_bit_is_negative: {
    args: {script: '0180'},
    msg: 'A byte with its sign bit set is a negative number',
    result: {},
  },
  a_number_that_needs_a_sign_byte_is_two_bytes: {
    args: {script: '028000'},
    msg: 'A number with the sign bit of its byte set takes another byte',
    result: {number: 128},
  },
  a_one_byte_number_pushed_as_two_bytes_is_not_decoded: {
    args: {script: '027f00'},
    msg: 'A one byte number that is pushed as two bytes is not decoded',
    result: {},
  },
  the_largest_two_byte_number_is_decoded: {
    args: {script: '02ff7f'},
    msg: 'The largest two byte number is decoded',
    result: {number: 32767},
  },
  two_bytes_with_the_sign_bit_are_negative: {
    args: {script: '020080'},
    msg: 'Two bytes with the sign bit set are a negative number',
    result: {},
  },
  a_three_byte_number_is_decoded: {
    args: {script: '03008000'},
    msg: 'A number of three bytes is decoded',
    result: {number: 32768},
  },
  the_largest_four_byte_number_is_decoded: {
    args: {script: '04ffffff7f'},
    msg: 'The largest four byte number is decoded',
    result: {number: 2147483647},
  },
  a_padded_four_byte_number_is_not_decoded: {
    args: {script: '04ffff7f00'},
    msg: 'A number with an extra zero byte is not decoded',
    result: {},
  },
  a_five_byte_number_is_not_decoded: {
    args: {script: '050000008000'},
    msg: 'A number of five bytes is not decoded',
    result: {},
  },
  a_number_pushed_with_pushdata_is_not_decoded: {
    args: {script: '4c0111'},
    msg: 'A number pushed with OP_PUSHDATA1 is not decoded',
    result: {},
  },
  an_empty_script_has_no_number: {
    args: {script: ''},
    msg: 'An empty script pushes no number',
    result: {},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const got = pushedNumber({script: hexAsBuffer(args.script)});

    strictSame(got, result, 'Got expected number');

    return;
  });
});
