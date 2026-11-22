const {createHash} = require('node:crypto');

const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const {tapscriptFragments} = require('./../../script');

const {alloc} = Buffer;
const a = '1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f';
const b = '4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766';
const c = '531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337';
const hash20 = '0101010101010101010101010101010101010101';
const hash32 = '0202020202020202020202020202020202020202020202020202020202020202';
const keyA = {keys: [a], required: 1};
const keyB = {keys: [b], required: 1};
const sizeCheck = '82012088';
const sha256 = n => createHash('sha256').update(n).digest('hex');

// Unique keys and the multi_a script that checks all of them
const keysOf = count => [...Array(count).keys()].map(n => sha256(`${n}`));
const multiA = keys => keys.map((key, i) => `20${key}${!i ? 'ac' : 'ba'}`);

// A count of keys pushed as a two byte little endian number
const pushOf = n => {
  const number = alloc(2);

  number.writeUInt16LE(n);

  return `02${number.toString('hex')}`;
};

const allOf = keys => `${multiA(keys).join('')}${pushOf(keys.length)}9c`;
const keys998 = keysOf(998);
const keys999 = keysOf(999);

// Test scenarios, in the encodings that miniscript compiles fragments to
const tests = {
  a_key_is_a_fragment: {
    args: {script: `20${a}ac`},
    msg: 'A key checked with OP_CHECKSIG is pk',
    result: {fragments: [keyA]},
  },
  a_verified_key_and_a_key_are_fragments: {
    args: {script: `20${a}ad20${b}ac`},
    msg: 'A key checked with OP_CHECKSIGVERIFY is v:pk',
    result: {fragments: [keyA, keyB]},
  },
  k_of_n_keys_are_a_fragment: {
    args: {script: `20${a}ac20${b}ba20${c}ba529c`},
    msg: 'Keys checked with OP_CHECKSIGADD and OP_NUMEQUAL are multi_a',
    result: {fragments: [{keys: [a, b, c], required: 2}]},
  },
  verified_k_of_n_keys_are_a_fragment: {
    args: {script: `20${a}ac20${b}ba529d20${c}ac`},
    msg: 'Keys checked with OP_NUMEQUALVERIFY are v:multi_a',
    result: {
      fragments: [{keys: [a, b], required: 2}, {keys: [c], required: 1}],
    },
  },
  a_relative_timelock_ends_a_script: {
    args: {script: `20${a}ad029000b2`},
    msg: 'A number checked with OP_CHECKSEQUENCEVERIFY is older',
    result: {fragments: [keyA, {older: 144}]},
  },
  a_verified_relative_timelock_is_a_fragment: {
    args: {script: `029000b26920${a}ac`},
    msg: 'A relative timelock followed by OP_VERIFY is v:older',
    result: {fragments: [{older: 144}, keyA]},
  },
  an_absolute_timelock_ends_a_script: {
    args: {script: `20${a}ad0400e1f505b1`},
    msg: 'A number checked with OP_CHECKLOCKTIMEVERIFY is after',
    result: {fragments: [keyA, {after: 100000000}]},
  },
  a_verified_absolute_timelock_is_a_fragment: {
    args: {script: `55b16920${a}ac`},
    msg: 'An absolute timelock followed by OP_VERIFY is v:after',
    result: {fragments: [{after: 5}, keyA]},
  },
  a_verified_sha256_hashlock_is_a_fragment: {
    args: {script: `${sizeCheck}a820${hash32}8820${a}ac`},
    msg: 'A sha256 hashlock followed by more of the script is v:sha256',
    result: {fragments: [{hash: hash32, hash_function: 'sha256'}, keyA]},
  },
  a_hash256_hashlock_ends_a_script: {
    args: {script: `20${a}ad${sizeCheck}aa20${hash32}87`},
    msg: 'A hash256 hashlock checked with OP_EQUAL ends a script',
    result: {fragments: [keyA, {hash: hash32, hash_function: 'hash256'}]},
  },
  a_ripemd160_hashlock_is_a_fragment: {
    args: {script: `${sizeCheck}a614${hash20}8820${a}ac`},
    msg: 'A ripemd160 hashlock checks a 20 byte hash',
    result: {fragments: [{hash: hash20, hash_function: 'ripemd160'}, keyA]},
  },
  a_hash160_hashlock_is_a_fragment: {
    args: {script: `20${a}ad${sizeCheck}a914${hash20}87`},
    msg: 'A hash160 hashlock checks a 20 byte hash',
    result: {fragments: [keyA, {hash: hash20, hash_function: 'hash160'}]},
  },
  a_timelock_left_by_op_drop_is_not_a_fragment: {
    args: {script: `20${a}ac029000b275`},
    msg: 'A key and a timelock that OP_DROP removes are not miniscript',
    result: {},
  },
  a_script_ending_with_a_verify_is_not_a_fragment: {
    args: {script: `20${a}ad`},
    msg: 'A script that ends with a verify fragment is not miniscript',
    result: {},
  },
  a_key_check_before_more_script_is_not_a_fragment: {
    args: {script: `20${a}ac20${b}ac`},
    msg: 'A key checked with OP_CHECKSIG must end the script',
    result: {},
  },
  k_of_n_with_another_check_is_not_a_fragment: {
    args: {script: `20${a}ac20${b}ba5287`},
    msg: 'A count of signatures is checked with OP_NUMEQUAL',
    result: {},
  },
  more_signatures_than_keys_are_not_a_fragment: {
    args: {script: `20${a}ac20${b}ba539c`},
    msg: 'A count of signatures cannot be more than the count of keys',
    result: {},
  },
  more_than_999_keys_are_not_a_fragment: {
    args: {script: `20${a}ac${`20${b}ba`.repeat(999)}519c`},
    msg: 'More than 999 keys are not multi_a',
    result: {},
  },
  a_hash_of_the_wrong_size_is_not_a_fragment: {
    args: {script: `${sizeCheck}a814${hash20}8820${a}ac`},
    msg: 'A sha256 hashlock checks a 32 byte hash',
    result: {},
  },
  a_hashlock_of_another_preimage_size_is_not_a_fragment: {
    args: {script: `82011f88a820${hash32}8820${a}ac`},
    msg: 'A hashlock checks that its preimage is 32 bytes',
    result: {},
  },
  a_hashlock_that_is_not_checked_is_not_a_fragment: {
    args: {script: `20${a}ad${sizeCheck}a820${hash32}69`},
    msg: 'A hashlock checks its hash with OP_EQUAL or OP_EQUALVERIFY',
    result: {},
  },
  an_unknown_opcode_is_not_a_fragment: {
    args: {script: `20${a}ad51`},
    msg: 'An opcode that starts no fragment is not miniscript',
    result: {},
  },
  a_repeated_key_is_not_a_fragment: {
    args: {script: `20${a}ad20${a}ac`},
    msg: 'A key can only be in a miniscript once',
    result: {},
  },
  a_script_without_keys_is_not_a_fragment: {
    args: {script: `029000b26955b1`},
    msg: 'A miniscript needs a signature',
    result: {},
  },
  mixed_relative_timelocks_are_not_fragments: {
    args: {script: `20${a}ad029000b26903010040b2`},
    msg: 'Height and time relative timelocks cannot both be met',
    result: {},
  },
  mixed_absolute_timelocks_are_not_fragments: {
    args: {script: `20${a}ad55b169040065cd1db1`},
    msg: 'Height and time absolute timelocks cannot both be met',
    result: {},
  },
  a_push_with_pushdata_is_not_a_fragment: {
    args: {script: `4c20${a}ac`},
    msg: 'A key pushed with OP_PUSHDATA1 is not miniscript',
    result: {},
  },
  a_push_past_the_end_is_not_a_fragment: {
    args: {script: `20${a}`.slice(0, -2)},
    msg: 'A push that runs past the end of the script is not miniscript',
    result: {},
  },
  a_script_at_the_stack_limit_is_a_fragment: {
    args: {script: `20${a}ad${allOf(keys998)}`},
    msg: 'A script that runs with 1000 stack elements is miniscript',
    result: {
      fragments: [keyA, {keys: keys998, required: 998}],
    },
  },
  a_script_over_the_stack_limit_is_marked: {
    args: {script: `20${a}ad${allOf(keys999)}`},
    msg: 'A script that needs over 1000 stack elements is not miniscript',
    result: {is_over_stack_limit: true},
  },
  a_hashlock_at_the_stack_limit_is_a_fragment: {
    args: {script: `${sizeCheck}a820${hash32}88${allOf(keys998.slice(1))}`},
    msg: 'A hashlock pushes two elements as it runs, within the stack limit',
    result: {
      fragments: [
        {hash: hash32, hash_function: 'sha256'},
        {keys: keys998.slice(1), required: 997},
      ],
    },
  },
  a_hashlock_over_the_stack_limit_is_marked: {
    args: {script: `${sizeCheck}a820${hash32}88${allOf(keys998)}`},
    msg: 'A hashlock pushing two elements over the stack limit is rejected',
    result: {is_over_stack_limit: true},
  },
  an_empty_script_has_no_fragments: {
    args: {script: ''},
    msg: 'An empty script has no fragments',
    result: {},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    strictSame(tapscriptFragments(args), result, 'Got expected fragments');

    return;
  });
});
