const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {scanTapscript} = require('./../../script');

const key = '1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f';

// Test scenarios
const tests = {
  a_script_without_op_success_does_not_succeed: {
    args: {script: `20${key}ac`},
    msg: 'A script without OP_SUCCESSx does not succeed without running',
    result: {is_decodable: true, is_success: false},
  },
  op_success_80_succeeds: {
    args: {script: '50'},
    msg: 'OP_SUCCESS80 makes a script succeed',
    result: {is_decodable: true, is_success: true},
  },
  op_success_in_the_range_succeeds: {
    args: {script: `20${key}acfe`},
    msg: 'OP_SUCCESS254 after other opcodes makes a script succeed',
    result: {is_decodable: true, is_success: true},
  },
  op_checksigadd_is_not_op_success: {
    args: {script: `20${key}ba`},
    msg: 'OP_CHECKSIGADD is not OP_SUCCESSx',
    result: {is_decodable: true, is_success: false},
  },
  op_success_bytes_in_pushed_data_do_not_succeed: {
    args: {script: '0150'},
    msg: 'An OP_SUCCESSx byte inside pushed data does not succeed',
    result: {is_decodable: true, is_success: false},
  },
  op_success_after_a_pushdata_succeeds: {
    args: {script: '4d0200aaaa50'},
    msg: 'OP_SUCCESSx after an OP_PUSHDATA2 push makes a script succeed',
    result: {is_decodable: true, is_success: true},
  },
  op_success_after_a_push_past_the_end_does_not_succeed: {
    args: {script: '4c0550'},
    msg: 'OP_SUCCESSx inside a push past the end of the script does not count',
    result: {is_decodable: false, is_success: false},
  },
  a_truncated_push_before_op_success_does_not_decode: {
    args: {script: '0201'},
    msg: 'A direct push that runs past the end does not decode',
    result: {is_decodable: false, is_success: false},
  },
  op_success_before_a_truncated_push_succeeds: {
    args: {script: '500201'},
    msg: 'OP_SUCCESSx before a push past the end makes a script succeed',
    result: {is_decodable: true, is_success: true},
  },
  a_push_length_past_the_end_does_not_succeed: {
    args: {script: '4d02'},
    msg: 'A push length that runs past the end of the script does not succeed',
    result: {is_decodable: false, is_success: false},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    strictSame(scanTapscript(args), result, 'Got expected scan');

    return;
  });
});
