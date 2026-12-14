const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const {signedMusig2Sessions} = require('./../../spends');

const aggregate = '030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4';
const leafHash = '42'.repeat(32);
const participants = ['02' + '11'.repeat(32), '03' + '22'.repeat(32)];

const keySpend = {aggregate_key: aggregate, participant_keys: participants};
const scriptSpend = {...keySpend, leaf_hash: leafHash};

const signature = (key, leaf_hash) => ({
  leaf_hash,
  aggregate_key: aggregate,
  participant_key: key,
});

// Test scenarios
const tests = [
  {
    args: {input: {}, sessions: [keySpend, scriptSpend]},
    msg: 'Sessions without partial signatures are not signed',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        musig2_partial_signatures: participants.map(n => signature(n)),
      },
      sessions: [keySpend, scriptSpend],
    },
    msg: 'A session that every participant signed is signed',
    result: {sessions: [keySpend]},
  },
  {
    args: {
      input: {
        musig2_partial_signatures: [
          signature(participants[0], leafHash),
          signature(participants[1]),
        ],
      },
      sessions: [keySpend, scriptSpend],
    },
    msg: 'Partial signatures of another leaf do not sign a session',
    result: {sessions: []},
  },
  {
    args: {
      input: {
        musig2_partial_signatures: participants.map(n => ({
          ...signature(n, leafHash),
          aggregate_key: `02${aggregate.slice(2)}`,
        })),
      },
      sessions: [keySpend, scriptSpend],
    },
    msg: 'Partial signatures of another aggregate key do not sign a session',
    result: {sessions: []},
  },
];

// Run the tests
tests.forEach(({args, msg, result}) => {
  return test(msg, () => {
    deepEqual(signedMusig2Sessions(args), result, 'Got expected sessions');

    return;
  });
});
