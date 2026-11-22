const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const fragmentSatisfaction = require('./../../spends/fragment_satisfaction');

const a = '1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f';
const b = '4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766';
const bufferAsHex = buffer => buffer.toString('hex');
const hash = '0202020202020202020202020202020202020202020202020202020202020202';
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const leafHash = '0303030303030303030303030303030303030303030303030303030303030303';
const preimage = '0404040404040404040404040404040404040404040404040404040404040404';
const signature = '05'.repeat(64);

// Test scenarios
const tests = {
  keys_with_enough_signatures_are_satisfied: {
    args: {fragment: {keys: [a, b], required: 1}, signatures: [a, b]},
    msg: 'Keys are satisfied with exactly the required count of signatures',
    result: {elements: [signature, '']},
  },
  keys_without_enough_signatures_are_not_satisfied: {
    args: {fragment: {keys: [a, b], required: 2}, signatures: [b]},
    msg: 'Keys without the required count of signatures are not satisfied',
    result: {unmet: 'ExpectedMoreTaprootLeafSignaturesToFinalizeInput'},
  },
  a_relative_timelock_that_is_met_is_satisfied: {
    args: {fragment: {older: 144}, sequence: 144},
    msg: 'A relative timelock is met by an input sequence as long',
    result: {elements: []},
  },
  a_relative_timelock_that_is_too_long_is_not_met: {
    args: {fragment: {older: 144}, sequence: 143},
    msg: 'A relative timelock is not met by a shorter input sequence',
    result: {unmet: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput'},
  },
  a_relative_timelock_of_another_type_is_not_met: {
    args: {fragment: {older: 144}, sequence: 4194448},
    msg: 'A height relative timelock is not met by a time sequence',
    result: {unmet: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput'},
  },
  a_relative_timelock_with_a_disabled_sequence_is_not_met: {
    args: {fragment: {older: 144}, sequence: 4294967295},
    msg: 'A relative timelock is not met when the sequence disables it',
    result: {unmet: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput'},
  },
  a_relative_timelock_of_a_version_one_transaction_is_not_met: {
    args: {fragment: {older: 144}, sequence: 144, version: 1},
    msg: 'A relative timelock is not met in a version 1 transaction',
    result: {unmet: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput'},
  },
  an_absolute_timelock_that_is_met_is_satisfied: {
    args: {fragment: {after: 500}, locktime: 500},
    msg: 'An absolute timelock is met by a lock time as late',
    result: {elements: []},
  },
  an_absolute_timelock_that_is_too_late_is_not_met: {
    args: {fragment: {after: 500}, locktime: 499},
    msg: 'An absolute timelock is not met by an earlier lock time',
    result: {unmet: 'ExpectedLockTimeForTaprootLeafTimelockToFinalizeInput'},
  },
  an_absolute_timelock_of_another_type_is_not_met: {
    args: {fragment: {after: 500}, locktime: 500000000},
    msg: 'A height absolute timelock is not met by a time lock time',
    result: {unmet: 'ExpectedLockTimeForTaprootLeafTimelockToFinalizeInput'},
  },
  an_absolute_timelock_with_a_final_sequence_is_not_met: {
    args: {fragment: {after: 500}, locktime: 500, sequence: 4294967295},
    msg: 'An absolute timelock is not met when the input sequence is final',
    result: {unmet: 'ExpectedLockTimeForTaprootLeafTimelockToFinalizeInput'},
  },
  a_hashlock_with_its_preimage_is_satisfied: {
    args: {fragment: {hash, hash_function: 'sha256'}, preimage},
    msg: 'A hashlock is satisfied with its preimage',
    result: {elements: [preimage]},
  },
  a_hashlock_without_its_preimage_is_not_satisfied: {
    args: {fragment: {hash, hash_function: 'sha256'}},
    msg: 'A hashlock is not satisfied without its preimage',
    result: {unmet: 'ExpectedPreimageForTaprootLeafHashlockToFinalizeInput'},
  },
  a_hashlock_with_a_short_preimage_is_not_satisfied: {
    args: {fragment: {hash, hash_function: 'sha256'}, preimage: '04'},
    msg: 'A hashlock is only satisfied with a 32 byte preimage',
    result: {unmet: 'ExpectedPreimageForTaprootLeafHashlockToFinalizeInput'},
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const {fragment} = args;
    const preimages = new Map();
    const signatures = new Map();

    (args.signatures || []).forEach(key => {
      return signatures.set(`${key}:${leafHash}`, hexAsBuffer(signature));
    });

    if (args.preimage !== undefined) {
      preimages.set(`sha256:${hash}`, hexAsBuffer(args.preimage));
    }

    const {elements, unmet} = fragmentSatisfaction({
      fragment,
      preimages,
      signatures,
      leaf_hash: leafHash,
      locktime: args.locktime || 0,
      sequence: args.sequence === undefined ? 0 : args.sequence,
      version: args.version || 2,
    });

    const got = !elements ? {unmet} : {elements: elements.map(bufferAsHex)};

    strictSame(got, result, 'Got expected satisfaction');

    return;
  });
});
