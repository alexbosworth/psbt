const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const {pushOnlyStack} = require('./../../script');

const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');

// Test scenarios
const tests = {
  pushes_are_added_to_the_stack: {
    args: {script: '0101', stack: [hexAsBuffer('02')]},
    msg: 'Data that a script pushes is added on top of the stack',
    result: {stack: [hexAsBuffer('02'), hexAsBuffer('01')]},
  },
  a_script_that_does_more_than_push_is_not_run: {
    args: {script: '5175', stack: []},
    msg: 'A script with an opcode that is not a push is not run',
    result: {},
  },
  a_script_that_does_not_decode_fails: {
    args: {script: '0201', stack: []},
    msg: 'A script with a push past its end fails',
    result: {is_failed: true},
  },
  op_reserved_fails: {
    args: {script: '50', stack: []},
    msg: 'OP_RESERVED is not a push and fails when it runs',
    result: {is_failed: true},
  },
  a_push_over_520_bytes_fails: {
    args: {script: `4d0902${'00'.repeat(521)}`, stack: []},
    msg: 'A push of more than 520 bytes fails',
    result: {is_failed: true},
  },
  a_push_of_520_bytes_is_run: {
    args: {script: `4d0802${'00'.repeat(520)}`, stack: []},
    msg: 'A push of 520 bytes is run',
    result: {stack: [Buffer.alloc(520)]},
  },
  a_stack_over_1000_elements_fails: {
    args: {script: '51', stack: Array(1000).fill(hexAsBuffer('01'))},
    msg: 'A push that takes the stack over 1,000 elements fails',
    result: {is_failed: true},
  },
  a_stack_of_1000_elements_is_run: {
    args: {script: '51', stack: Array(999).fill(hexAsBuffer('01'))},
    msg: 'A push that takes the stack to 1,000 elements is run',
    result: {
      stack: [...Array(999).fill(hexAsBuffer('01')), hexAsBuffer('01')],
    },
  },
};

Object.entries(tests).forEach(([description, {args, msg, result}]) => {
  return test(description, () => {
    deepEqual(pushOnlyStack(args), result, msg);

    return;
  });
});
