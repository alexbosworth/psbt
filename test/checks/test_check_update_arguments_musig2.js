const {doesNotThrow} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkUpdateArguments = require('./../../checks/check_update_arguments');

const aggregate = '030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4';
const leafHash = 'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c';
const participant = '02346b99593357107c9d3459e9deba8d3eaf44e6636c85c7f853eb90ba52e8cd00';
const partialSignature = '0e57ca4ca0de1a3116d3fd6baf19d38572e47e8ff024e7efc39512751e54ed31';
const publicNonce = '02529b19d7879ccc04c915487f5f1341bc6858b0bc74e5036c643d37b53a4371b503b7f8afe3263fcb3ef2454fe16f3a6759c5600c78e637b8dfa0d83e8552882056';

const transaction = {
  inputs: [{id: 'b1'.repeat(32), vout: 0}],
  outputs: [{script: '0014' + '77'.repeat(20), tokens: 50000}],
};

const nonce = {
  aggregate_key: aggregate,
  participant_key: participant,
  public_nonce: publicNonce,
  vin: 0,
};

const signature = {
  aggregate_key: aggregate,
  partial_signature: partialSignature,
  participant_key: participant,
  vin: 0,
};

// Test scenarios
const tests = [
  {
    args: {
      musig2_partial_signatures: [
        signature,
        {...signature, leaf_hash: leafHash},
      ],
      musig2_participants: [{participant_keys: [participant, aggregate]}],
      musig2_public_nonces: [nonce, {...nonce, leaf_hash: leafHash}],
    },
    msg: 'MuSig2 participants, nonces and partial signatures are accepted',
  },
  {
    args: {
      musig2_partial_signatures: [signature],
      musig2_public_nonces: [nonce],
    },
    msg: 'A nonce and partial signature of a participant are accepted',
  },
  {
    args: {musig2_participants: {participant_keys: [participant]}},
    err: 'ExpectedArrayOfValuesToUpdatePsbt',
    msg: 'MuSig2 participants are an array',
  },
  {
    args: {musig2_public_nonces: nonce},
    err: 'ExpectedArrayOfValuesToUpdatePsbt',
    msg: 'MuSig2 public nonces are an array',
  },
  {
    args: {musig2_partial_signatures: signature},
    err: 'ExpectedArrayOfValuesToUpdatePsbt',
    msg: 'MuSig2 partial signatures are an array',
  },
  {
    args: {musig2_participants: [{}]},
    err: 'ExpectedParticipantKeysForMusig2Participants',
    msg: 'MuSig2 participants have participant keys',
  },
  {
    args: {musig2_participants: [{participant_keys: []}]},
    err: 'ExpectedParticipantKeysForMusig2Participants',
    msg: 'MuSig2 participants have at least one key',
  },
  {
    args: {musig2_participants: [{participant_keys: [participant.slice(2)]}]},
    err: 'ExpectedCompressedKeysForMusig2Participants',
    msg: 'MuSig2 participant keys are compressed keys',
  },
  {
    args: {
      musig2_participants: [{
        participant_keys: [participant, participant.toUpperCase()],
      }],
    },
    err: 'UnsupportedRepeatedMusig2ParticipantKey',
    msg: 'A MuSig2 participant key is not repeated',
  },
  {
    args: {musig2_public_nonces: [{...nonce, vin: 1}]},
    err: 'ExpectedInputIndexForMusig2FieldToUpdatePsbt',
    msg: 'A MuSig2 public nonce is for an input',
  },
  {
    args: {
      musig2_public_nonces: [{...nonce, aggregate_key: aggregate.slice(2)}],
    },
    err: 'ExpectedAggregateKeyForMusig2FieldToUpdatePsbt',
    msg: 'A MuSig2 public nonce is for a compressed aggregate key',
  },
  {
    args: {musig2_public_nonces: [{...nonce, participant_key: undefined}]},
    err: 'ExpectedParticipantKeyForMusig2FieldToUpdatePsbt',
    msg: 'A MuSig2 public nonce is for a participant key',
  },
  {
    args: {musig2_public_nonces: [{...nonce, leaf_hash: 'leaf'}]},
    err: 'ExpectedLeafHashForMusig2FieldToUpdatePsbt',
    msg: 'A MuSig2 public nonce leaf hash is a hash',
  },
  {
    args: {
      musig2_public_nonces: [{...nonce, public_nonce: publicNonce.slice(2)}],
    },
    err: 'ExpectedPublicNonceForMusig2PublicNonce',
    msg: 'A MuSig2 public nonce is 66 bytes',
  },
  {
    args: {
      musig2_public_nonces: [
        nonce,
        {...nonce, participant_key: participant.toUpperCase()},
      ],
    },
    err: 'UnexpectedDuplicateMusig2PublicNonceToUpdatePsbt',
    msg: 'A participant has one public nonce for a session',
  },
  {
    args: {musig2_partial_signatures: [{...signature, vin: -1}]},
    err: 'ExpectedInputIndexForMusig2FieldToUpdatePsbt',
    msg: 'A MuSig2 partial signature is for an input',
  },
  {
    args: {
      musig2_partial_signatures: [{...signature, partial_signature: '00'}],
    },
    err: 'ExpectedPartialSignatureForMusig2PartialSignature',
    msg: 'A MuSig2 partial signature is 32 bytes',
  },
  {
    args: {musig2_partial_signatures: [signature, signature]},
    err: 'UnexpectedDuplicateMusig2PartialSignatureToUpdatePsbt',
    msg: 'A participant has one partial signature for a session',
  },
];

// Run the tests
tests.forEach(({args, err, msg}) => {
  return test(msg, () => {
    const check = () => checkUpdateArguments({transaction, update: args});

    if (!!err) {
      throws(check, new Error(err), 'Got expected error');

      return;
    }

    doesNotThrow(check, 'Arguments are valid');

    return;
  });
});
