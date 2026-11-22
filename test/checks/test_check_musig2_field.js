const {doesNotThrow} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {checkMusig2Field} = require('./../../checks');

const aggregate = '02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13';
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const invalidKey = '02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';
const leafHash = '4242424242424242424242424242424242424242424242424242424242424242';
const nonce = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee502f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
const participant = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
const signature = '0707070707070707070707070707070707070707070707070707070707070707';
const uncompressedPrefixKey = '04e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13';

// Test scenarios
const tests = {
  participants_of_an_aggregate_key_are_valid: {
    args: {data: aggregate, type: 'participant_pubkeys', value: nonce},
    msg: 'Participant public keys of an aggregate public key are valid',
  },
  no_participants_of_an_aggregate_key_are_valid: {
    args: {data: aggregate, type: 'participant_pubkeys', value: ''},
    msg: 'An empty list of participants is valid, as in Bitcoin Core',
  },
  participants_need_an_aggregate_key: {
    args: {data: aggregate.slice(2), type: 'participant_pubkeys', value: ''},
    err: 'ExpectedValidKeySizeForMusig2Field',
    msg: 'Participants are keyed by a 33 byte aggregate public key',
  },
  participants_need_only_an_aggregate_key: {
    args: {data: `${aggregate}00`, type: 'participant_pubkeys', value: ''},
    err: 'ExpectedValidKeySizeForMusig2Field',
    msg: 'Participants are keyed by only the aggregate public key',
  },
  participants_need_a_valid_aggregate_key: {
    args: {data: invalidKey, type: 'participant_pubkeys', value: ''},
    err: 'ExpectedValidMusig2AggregatePublicKey',
    msg: 'Participants are keyed by a valid aggregate public key',
  },
  participants_need_a_compressed_aggregate_key: {
    args: {
      data: uncompressedPrefixKey,
      type: 'participant_pubkeys',
      value: '',
    },
    err: 'ExpectedValidMusig2AggregatePublicKey',
    msg: 'Participants are keyed by a compressed aggregate public key',
  },
  participants_are_whole_public_keys: {
    args: {data: aggregate, type: 'participant_pubkeys', value: `${nonce}00`},
    err: 'ExpectedValidSizeForMusig2ParticipantPublicKeys',
    msg: 'Participant public keys are each 33 bytes',
  },
  participants_are_valid_public_keys: {
    args: {
      data: aggregate,
      type: 'participant_pubkeys',
      value: `${participant}${invalidKey}`,
    },
    err: 'ExpectedValidMusig2ParticipantPublicKey',
    msg: 'Every participant public key must be valid',
  },
  a_public_nonce_is_valid: {
    args: {
      data: `${participant}${aggregate}`,
      type: 'pub_nonce',
      value: nonce,
    },
    msg: 'A public nonce of a participant for an aggregate key is valid',
  },
  a_public_nonce_for_a_leaf_is_valid: {
    args: {
      data: `${participant}${aggregate}${leafHash}`,
      type: 'pub_nonce',
      value: nonce,
    },
    msg: 'A public nonce for a taproot leaf is valid',
  },
  a_public_nonce_needs_a_participant_and_aggregate_key: {
    args: {data: aggregate, type: 'pub_nonce', value: nonce},
    err: 'ExpectedValidKeySizeForMusig2Field',
    msg: 'A public nonce is keyed by a participant and aggregate public key',
  },
  a_public_nonce_needs_a_whole_leaf_hash: {
    args: {
      data: `${participant}${aggregate}${leafHash.slice(2)}`,
      type: 'pub_nonce',
      value: nonce,
    },
    err: 'ExpectedValidKeySizeForMusig2Field',
    msg: 'A public nonce leaf hash is 32 bytes',
  },
  a_public_nonce_needs_a_valid_aggregate_key: {
    args: {
      data: `${participant}${invalidKey}`,
      type: 'pub_nonce',
      value: nonce,
    },
    err: 'ExpectedValidMusig2AggregatePublicKey',
    msg: 'A public nonce is keyed by a valid aggregate public key',
  },
  a_public_nonce_needs_a_valid_participant_key: {
    args: {data: `${invalidKey}${aggregate}`, type: 'pub_nonce', value: nonce},
    err: 'ExpectedValidMusig2ParticipantPublicKey',
    msg: 'A public nonce is keyed by a valid participant public key',
  },
  a_public_nonce_is_not_short: {
    args: {
      data: `${participant}${aggregate}`,
      type: 'pub_nonce',
      value: nonce.slice(2),
    },
    err: 'ExpectedValidSizeForMusig2PublicNonce',
    msg: 'A public nonce shorter than 66 bytes is rejected',
  },
  a_public_nonce_is_not_long: {
    args: {
      data: `${participant}${aggregate}`,
      type: 'pub_nonce',
      value: `${nonce}00`,
    },
    err: 'ExpectedValidSizeForMusig2PublicNonce',
    msg: 'A public nonce longer than 66 bytes is rejected',
  },
  a_partial_signature_is_valid: {
    args: {
      data: `${participant}${aggregate}`,
      type: 'partial_sig',
      value: signature,
    },
    msg: 'A partial signature of a participant for an aggregate is valid',
  },
  a_partial_signature_for_a_leaf_is_valid: {
    args: {
      data: `${participant}${aggregate}${leafHash}`,
      type: 'partial_sig',
      value: signature,
    },
    msg: 'A partial signature for a taproot leaf is valid',
  },
  a_partial_signature_is_not_short: {
    args: {
      data: `${participant}${aggregate}`,
      type: 'partial_sig',
      value: signature.slice(2),
    },
    err: 'ExpectedValidSizeForMusig2PartialSignature',
    msg: 'A partial signature shorter than 32 bytes is rejected',
  },
  a_partial_signature_is_not_long: {
    args: {
      data: `${participant}${aggregate}`,
      type: 'partial_sig',
      value: `${signature}00`,
    },
    err: 'ExpectedValidSizeForMusig2PartialSignature',
    msg: 'A partial signature longer than 32 bytes is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg}) => {
  return test(msg, () => {
    const check = () => checkMusig2Field({
      data: hexAsBuffer(args.data),
      type: args.type,
      value: hexAsBuffer(args.value),
    });

    if (!!err) {
      throws(check, new Error(err), 'Got expected error');

      return;
    }

    doesNotThrow(check, 'Field is valid');

    return;
  });
});
