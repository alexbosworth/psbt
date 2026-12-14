const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {decodeWif} = require('@alexbosworth/blockchain');

const {aggregateKeys} = require('./../../musig2');
const {aggregateNonces} = require('./../../musig2');
const {generateNonce} = require('./../../musig2');
const {isValidPartialSignature} = require('./../../musig2');
const {musig2Contributions} = require('./../../spends');
const {musig2Signatures} = require('./../../spends');
const {partialSign} = require('./../../musig2');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const message = Buffer.alloc(32, 7);
const nothing = {partial_signatures: [], public_nonces: []};

// The signing keys of the participants, by their public keys
const signers = vectors.participants.map(n => {
  const {private_key} = decodeWif({network: 'btc', wif: n.mainnet_wif});

  return {private_key, public_key: n.public_key.toLowerCase()};
});

const keysOf = list => new Map(list.map(n => [n.public_key, n]));
const participantKeys = signers.map(n => n.public_key);

// A session of the aggregate key as the output key
const session = {
  message,
  aggregate_key: vectors.aggregate_key,
  leaf_hash: undefined,
  participant_keys: participantKeys,
  public_key: vectors.aggregate_key.slice(2),
  tweaks: [],
};

// A nonce that a participant makes outside of signPsbt
const callerNonce = signer => generateNonce({
  message,
  aggregate_key: hexAsBuffer(session.public_key),
  private_key: signer.private_key,
  public_key: hexAsBuffer(signer.public_key),
  random: Buffer.alloc(32, 1),
});

const nonceField = (signer, nonce) => ({
  aggregate_key: session.aggregate_key,
  participant_key: signer.public_key,
  public_nonce: bufferAsHex(nonce.public_nonce),
});

// Add contributions to the MuSig2 fields of an input
const withFields = (input, contributions) => ({
  ...input,
  musig2_partial_signatures: [
    ...(input.musig2_partial_signatures || []),
    ...contributions.partial_signatures,
  ],
  musig2_public_nonces: [
    ...(input.musig2_public_nonces || []),
    ...contributions.public_nonces,
  ],
});

// The partial signature of a participant is valid
const isValid = (input, signer) => {
  const nonces = participantKeys.map(key => {
    const nonce = input.musig2_public_nonces.find(n => {
      return n.participant_key === key;
    });

    return hexAsBuffer(nonce.public_nonce);
  });

  const signature = input.musig2_partial_signatures.find(n => {
    return n.participant_key === signer.public_key;
  });

  return isValidPartialSignature({
    message,
    aggregate_nonce: aggregateNonces({public_nonces: nonces}).aggregate_nonce,
    partial_signature: hexAsBuffer(signature.partial_signature),
    public_key: hexAsBuffer(signer.public_key),
    public_keys: participantKeys.map(hexAsBuffer),
    public_nonce: nonces[participantKeys.indexOf(signer.public_key)],
    tweaks: [],
  }).is_valid;
};

test('A participant does not sign while another has no nonce', () => {
  const contributions = musig2Contributions({
    input: {},
    keys: keysOf([signers[2]]),
    sessions: [session],
  });

  deepEqual(contributions, nothing, 'Nothing is made');

  // A nonce from one other participant is not enough
  const first = callerNonce(signers[0]);

  const withFirst = musig2Contributions({
    input: {musig2_public_nonces: [nonceField(signers[0], first)]},
    keys: keysOf([signers[2]]),
    sessions: [session],
  });

  deepEqual(withFirst, nothing, 'Nothing is made with one other nonce');

  return;
});

test('The last participant signs with a deterministic nonce', () => {
  const nonces = [0, 1].map(i => callerNonce(signers[i]));

  const input = {
    musig2_public_nonces: [0, 1].map(i => nonceField(signers[i], nonces[i])),
  };

  const contributions = musig2Contributions({
    input,
    keys: keysOf([signers[2]]),
    sessions: [session],
  });

  equal(contributions.public_nonces.length, 1, 'Last nonce is made');
  equal(contributions.partial_signatures.length, 1, 'Last participant signs');

  const signed = withFields(input, contributions);

  equal(isValid(signed, signers[2]), true, 'Partial signature is valid');

  // Signing again changes nothing
  const again = musig2Contributions({
    input: signed,
    keys: keysOf(signers),
    sessions: [session],
  });

  deepEqual(again, nothing, 'Nothing is made again');

  // Callers sign with their secret nonces and the signatures aggregate
  const {aggregate_nonce} = aggregateNonces({
    public_nonces: participantKeys.map(key => {
      return hexAsBuffer(signed.musig2_public_nonces.find(n => {
        return n.participant_key === key;
      }).public_nonce);
    }),
  });

  const callerSignatures = [0, 1].map(i => ({
    aggregate_key: session.aggregate_key,
    participant_key: signers[i].public_key,
    partial_signature: bufferAsHex(partialSign({
      aggregate_nonce,
      message,
      private_key: signers[i].private_key,
      public_keys: participantKeys.map(hexAsBuffer),
      secret_nonce: nonces[i].secret_nonce,
      tweaks: [],
    }).partial_signature),
  }));

  const complete = withFields(signed, {
    partial_signatures: callerSignatures,
    public_nonces: [],
  });

  const result = musig2Signatures({input: complete, sessions: [session]});

  equal(result.key_spend_sig.length, 128, 'Partial signatures aggregate');

  return;
});

test('Participants that are the rest of the signers sign together', () => {
  const first = callerNonce(signers[0]);

  const input = {musig2_public_nonces: [nonceField(signers[0], first)]};

  const contributions = musig2Contributions({
    input,
    keys: keysOf([signers[1], signers[2]]),
    sessions: [session],
  });

  equal(contributions.public_nonces.length, 2, 'Both make nonces');
  equal(contributions.partial_signatures.length, 2, 'Both sign');

  const signed = withFields(input, contributions);

  equal(isValid(signed, signers[1]), true, 'First signature is valid');
  equal(isValid(signed, signers[2]), true, 'Second signature is valid');

  return;
});

test('One signer with every key signs in one call', () => {
  const contributions = musig2Contributions({
    input: {},
    keys: keysOf(signers),
    sessions: [session],
  });

  equal(contributions.public_nonces.length, 3, 'Every key makes a nonce');
  equal(contributions.partial_signatures.length, 3, 'Every key signs');

  const {key_spend_sig} = musig2Signatures({
    input: withFields({}, contributions),
    sessions: [session],
  });

  equal(key_spend_sig.length, 128, 'Partial signatures aggregate');

  return;
});

test('A single participant signs in one call', () => {
  const [signer] = signers;

  const {point} = aggregateKeys({
    public_keys: [hexAsBuffer(signer.public_key)],
    tweaks: [],
  });

  const single = {
    message,
    aggregate_key: bufferAsHex(point),
    leaf_hash: undefined,
    participant_keys: [signer.public_key],
    public_key: bufferAsHex(point.subarray(1)),
    tweaks: [],
  };

  const contributions = musig2Contributions({
    input: {},
    keys: keysOf([signer]),
    sessions: [single],
  });

  equal(contributions.partial_signatures.length, 1, 'The participant signs');

  return;
});

test('A participant with a nonce made elsewhere does not sign', () => {
  const nonces = signers.map(signer => callerNonce(signer));

  const contributions = musig2Contributions({
    input: {
      musig2_public_nonces: signers.map((n, i) => nonceField(n, nonces[i])),
    },
    keys: keysOf(signers),
    sessions: [session],
  });

  deepEqual(contributions, nothing, 'No secret nonce to sign with');

  return;
});

test('A script spend session adds fields with its leaf hash', () => {
  const leafHash = '42'.repeat(32);

  const contributions = musig2Contributions({
    input: {},
    keys: keysOf(signers),
    sessions: [{...session, leaf_hash: leafHash}],
  });

  const fields = [
    ...contributions.public_nonces,
    ...contributions.partial_signatures,
  ];

  equal(fields.every(n => n.leaf_hash === leafHash), true, 'Leaf hash');

  return;
});
