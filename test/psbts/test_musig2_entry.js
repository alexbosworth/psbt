const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const musig2Entry = require('./../../psbts/musig2_entry');

// Test scenarios
const tests = {
  a_musig2_partial_signature_is_decoded: {
    args: {
      data: Buffer.from('02346b99593357107c9d3459e9deba8d3eaf44e6636c85c7f853eb90ba52e8cd00030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4', 'hex'),
      type: 'partial_sig',
      value: Buffer.from('0e57ca4ca0de1a3116d3fd6baf19d38572e47e8ff024e7efc39512751e54ed31', 'hex'),
    },
    msg: 'A MuSig2 partial signature is decoded',
    result: {
      entry: {
        aggregate_key: '030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4',
        leaf_hash: undefined,
        partial_signature: '0e57ca4ca0de1a3116d3fd6baf19d38572e47e8ff024e7efc39512751e54ed31',
        participant_key: '02346b99593357107c9d3459e9deba8d3eaf44e6636c85c7f853eb90ba52e8cd00',
      },
      field: 'musig2_partial_signatures',
    },
  },
  musig2_participant_keys_are_decoded: {
    args: {
      data: Buffer.from('02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13', 'hex'),
      type: 'participant_pubkeys',
      value: Buffer.from('02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9', 'hex'),
    },
    msg: 'MuSig2 participant keys are decoded',
    result: {
      entry: {
        aggregate_key: '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13',
        participant_keys: [
          '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
          '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
        ],
      },
      field: 'musig2_participants',
    },
  },
  a_musig2_public_nonce_is_decoded: {
    args: {
      data: Buffer.from('02346b99593357107c9d3459e9deba8d3eaf44e6636c85c7f853eb90ba52e8cd00030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4', 'hex'),
      type: 'pub_nonce',
      value: Buffer.from('02529b19d7879ccc04c915487f5f1341bc6858b0bc74e5036c643d37b53a4371b503b7f8afe3263fcb3ef2454fe16f3a6759c5600c78e637b8dfa0d83e8552882056', 'hex'),
    },
    msg: 'A MuSig2 public nonce is decoded',
    result: {
      entry: {
        aggregate_key: '030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4',
        leaf_hash: undefined,
        participant_key: '02346b99593357107c9d3459e9deba8d3eaf44e6636c85c7f853eb90ba52e8cd00',
        public_nonce: '02529b19d7879ccc04c915487f5f1341bc6858b0bc74e5036c643d37b53a4371b503b7f8afe3263fcb3ef2454fe16f3a6759c5600c78e637b8dfa0d83e8552882056',
      },
      field: 'musig2_public_nonces',
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(musig2Entry(args), result, 'Got expected result');

    return;
  });
});
