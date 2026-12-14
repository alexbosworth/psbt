const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const {mergedKeyOrigins} = require('./../../spends');

const origin = (public_key, leaf_hashes) => ({
  leaf_hashes,
  public_key,
  fingerprint: '01020304',
  path: 'm/1',
});

// Test scenarios
const tests = [
  {
    args: {added: [], existing: [], origins: [origin('aa', ['01'])]},
    msg: 'Origins are kept when nothing is added',
    result: {derivations: [origin('aa', ['01'])]},
  },
  {
    args: {
      added: [origin('bb', ['02', '01'])],
      existing: [],
      origins: [origin('aa', ['01'])],
    },
    msg: 'An origin of a new key is added with sorted leaf hashes',
    result: {derivations: [origin('aa', ['01']), origin('bb', ['01', '02'])]},
  },
  {
    args: {
      added: [origin('aa', ['03'])],
      existing: [{public_key: 'aa', leaf_hashes: ['02']}],
      origins: [origin('aa', ['01'])],
    },
    msg: 'Leaf hashes of a key are combined with existing leaf hashes',
    result: {derivations: [origin('aa', ['01', '02', '03'])]},
  },
  {
    args: {
      added: [origin('aa', ['02'])],
      existing: [{public_key: 'aa'}, {public_key: 'cc', leaf_hashes: ['05']}],
      origins: [],
    },
    msg: 'An existing origin without leaf hashes adds none',
    result: {derivations: [origin('aa', ['02'])]},
  },
  {
    args: {
      added: [origin('aa', ['02', '02'])],
      existing: [],
      origins: [origin('aa', ['02'])],
    },
    msg: 'A leaf hash is listed once',
    result: {derivations: [origin('aa', ['02'])]},
  },
];

// Run the tests
tests.forEach(({args, msg, result}) => {
  return test(msg, () => {
    deepEqual(mergedKeyOrigins(args), result, 'Got expected key origins');

    return;
  });
});
