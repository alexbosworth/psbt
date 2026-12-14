const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const hashAsScalar = require('./../../musig2/hash_as_scalar');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const order = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

// Test scenarios
const tests = [
  {
    args: {hash: hexAsBuffer('01'.repeat(32))},
    msg: 'A hash less than the order is a scalar as it is',
    result: {scalar: hexAsBuffer('01'.repeat(32))},
  },
  {
    args: {hash: Buffer.alloc(32)},
    msg: 'A hash of zero is not a scalar',
    result: {scalar: undefined},
  },
  {
    args: {hash: hexAsBuffer(order)},
    msg: 'A hash of the order reduces to zero, which is not a scalar',
    result: {scalar: undefined},
  },
  {
    args: {hash: hexAsBuffer('ff'.repeat(32))},
    msg: 'A hash over the order is reduced by the order',
    result: {
      scalar: hexAsBuffer(
        '000000000000000000000000000000014551231950b75fc4402da1732fc9bebe'
      ),
    },
  },
];

// Run the tests
tests.forEach(({args, msg, result}) => {
  return test(msg, () => {
    deepEqual(hashAsScalar(args), result, 'Got expected scalar');

    return;
  });
});
