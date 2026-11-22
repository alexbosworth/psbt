const {equal} = require('node:assert').strict;
const test = require('node:test');

const {isFailingScript} = require('./../../script');

const push521 = `4d0902${'00'.repeat(521)}`;

// Test scenarios
const tests = {
  a_script_that_runs_does_not_always_fail: {
    args: {script: '00636851'},
    msg: 'A script with balanced conditionals does not always fail',
    result: false,
  },
  a_script_that_does_not_decode_fails: {
    args: {script: '0201'},
    msg: 'A script that does not decode always fails',
    result: true,
  },
  a_push_over_520_bytes_fails: {
    args: {script: push521},
    msg: 'A push of more than 520 bytes always fails',
    result: true,
  },
  op_verif_fails_where_it_does_not_run: {
    args: {script: '0063656851'},
    msg: 'OP_VERIF fails even in a branch that does not run',
    result: true,
  },
  op_vernotif_fails_where_it_does_not_run: {
    args: {script: '0063666851'},
    msg: 'OP_VERNOTIF fails even in a branch that does not run',
    result: true,
  },
  an_endif_without_an_if_fails: {
    args: {script: '6851'},
    msg: 'An OP_ENDIF without an OP_IF always fails',
    result: true,
  },
  an_else_without_an_if_fails: {
    args: {script: '67516851'},
    msg: 'An OP_ELSE without an OP_IF always fails',
    result: true,
  },
  an_if_without_an_endif_fails: {
    args: {script: '006351'},
    msg: 'An OP_IF without an OP_ENDIF always fails',
    result: true,
  },
  nested_conditionals_that_balance_do_not_fail: {
    args: {script: '0064006367686851'},
    msg: 'Nested conditionals that balance do not always fail',
    result: false,
  },
  a_legacy_script_over_10000_bytes_fails: {
    args: {script: `${'00'.repeat(10000)}51`},
    msg: 'A legacy script over 10,000 bytes always fails',
    result: true,
  },
  a_tapscript_over_10000_bytes_does_not_fail: {
    args: {is_tapscript: true, script: `${'00'.repeat(10000)}51`},
    msg: 'A tapscript has no 10,000 byte limit',
    result: false,
  },
  a_legacy_script_with_202_opcodes_fails: {
    args: {script: `${'61'.repeat(202)}51`},
    msg: 'A legacy script with over 201 opcodes always fails',
    result: true,
  },
  a_tapscript_with_202_opcodes_does_not_fail: {
    args: {is_tapscript: true, script: `${'61'.repeat(202)}51`},
    msg: 'A tapscript has no limit of 201 opcodes',
    result: false,
  },
  a_legacy_disabled_opcode_fails_where_it_does_not_run: {
    args: {script: '00637e6851'},
    msg: 'A disabled opcode fails a legacy script even where it does not run',
    result: true,
  },
  a_tapscript_push_over_520_bytes_fails: {
    args: {is_tapscript: true, script: push521},
    msg: 'A tapscript push of more than 520 bytes always fails',
    result: true,
  },
  a_tapscript_with_unbalanced_conditionals_fails: {
    args: {is_tapscript: true, script: '6851'},
    msg: 'A tapscript with unbalanced conditionals always fails',
    result: true,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    equal(isFailingScript(args), result, 'Got expected result');

    return;
  });
});
