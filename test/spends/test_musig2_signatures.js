const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {verifySchnorr} = require('tiny-secp256k1');

const {decodeWif} = require('@alexbosworth/blockchain');
const {musig2Contributions} = require('./../../spends');
const {musig2Signatures} = require('./../../spends');
const vectors = require('./../fixtures/bip373_psbts');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const leafHash = 'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c';
const message = Buffer.alloc(32, 9);

const signers = vectors.participants.map(n => {
  const {private_key} = decodeWif({network: 'btc', wif: n.mainnet_wif});

  return {private_key, public_key: n.public_key.toLowerCase()};
});

const keySpend = {
  message,
  aggregate_key: vectors.aggregate_key,
  leaf_hash: undefined,
  participant_keys: signers.map(n => n.public_key),
  public_key: vectors.aggregate_key.slice(2),
  tweaks: [],
};

const scriptSpend = {...keySpend, leaf_hash: leafHash};

// Every participant signs the sessions
const signed = sessions => {
  const contributions = musig2Contributions({
    sessions,
    input: {},
    keys: new Map(signers.map(n => [n.public_key, n])),
    secret_nonces: [],
  });

  return {
    musig2_partial_signatures: contributions.partial_signatures,
    musig2_public_nonces: contributions.public_nonces,
  };
};

const input = signed([keySpend, scriptSpend]);

test('Partial signatures aggregate into a key spend signature', () => {
  const result = musig2Signatures({input, sessions: [keySpend, scriptSpend]});

  equal(result.key_spend_sig.length, 128, 'Default sighash signature');

  const isValid = verifySchnorr(
    message,
    hexAsBuffer(keySpend.public_key),
    hexAsBuffer(result.key_spend_sig)
  );

  equal(isValid, true, 'Key spend signature is valid');

  equal(result.script_signatures.length, 1, 'Script signature is made');

  const [scriptSignature] = result.script_signatures;

  equal(scriptSignature.leaf_hash, leafHash, 'Signature is for the leaf');
  equal(scriptSignature.public_key, keySpend.public_key, 'Signature key');
  equal(scriptSignature.signature.length, 128, 'Script signature');

  return;
});

test('A signature of another sighash type ends with its type', () => {
  const result = musig2Signatures({
    input: {...input, sighash_type: 0x81},
    sessions: [keySpend],
  });

  equal(result.key_spend_sig.length, 130, 'Signature has a sighash type');
  equal(result.key_spend_sig.slice(-2), '81', 'Sighash type is at the end');

  // A default sighash type signature is 64 bytes
  const defaulted = musig2Signatures({
    input: {...input, sighash_type: 0},
    sessions: [keySpend],
  });

  equal(defaulted.key_spend_sig.length, 128, 'Default type is not encoded');

  return;
});

test('Existing signatures are made again from partial signatures', () => {
  const made = musig2Signatures({input, sessions: [keySpend, scriptSpend]});

  // An invalid existing signature is replaced by the aggregate signature
  const result = musig2Signatures({
    input: {
      ...input,
      taproot_key_spend_sig: '00'.repeat(64),
      taproot_script_signatures: [{
        leaf_hash: scriptSpend.leaf_hash,
        public_key: scriptSpend.public_key,
        signature: '00'.repeat(64),
      }],
    },
    sessions: [keySpend, scriptSpend],
  });

  deepEqual(result, made, 'Signatures are made from the partial signatures');

  return;
});

test('A signature is made once for repeated sessions', () => {
  const result = musig2Signatures({
    input,
    sessions: [keySpend, keySpend, scriptSpend, scriptSpend],
  });

  const made = musig2Signatures({input, sessions: [keySpend, scriptSpend]});

  deepEqual(result, made, 'Each signature is made once');

  return;
});

test('A session without every partial signature is not aggregated', () => {
  const [, ...others] = input.musig2_partial_signatures.filter(n => {
    return n.leaf_hash === undefined;
  });

  const result = musig2Signatures({
    input: {...input, musig2_partial_signatures: others},
    sessions: [keySpend],
  });

  deepEqual(result, {
    err: undefined,
    key_spend_sig: undefined,
    script_signatures: [],
  });

  const noFields = musig2Signatures({input: {}, sessions: [keySpend]});

  deepEqual(noFields, {
    err: undefined,
    key_spend_sig: undefined,
    script_signatures: [],
  });

  return;
});

test('An invalid partial signature is not aggregated', () => {
  const partials = input.musig2_partial_signatures.map((n, i) => {
    return !!i ? n : {...n, partial_signature: '01'.repeat(32)};
  });

  const result = musig2Signatures({
    input: {...input, musig2_partial_signatures: partials},
    sessions: [keySpend, scriptSpend],
  });

  const [blamed] = partials;

  equal(result.err.message, 'ExpectedValidMusig2PartialSignature', 'Error');
  equal(result.err.cause.participant_key, blamed.participant_key, 'Blame');
  equal(result.key_spend_sig, undefined, 'The key spend is not aggregated');
  equal(result.script_signatures.length, 1, 'Other sessions are aggregated');

  return;
});

test('An invalid public nonce is blamed on its participant', () => {
  // The x coordinate of zero is not on the curve
  const invalid = `02${'00'.repeat(32)}02${'00'.repeat(32)}`;

  const nonces = input.musig2_public_nonces.map((n, i) => {
    return i !== 1 ? n : {...n, public_nonce: invalid};
  });

  const blamed = nonces[1];

  const result = musig2Signatures({
    input: {...input, musig2_public_nonces: nonces},
    sessions: [keySpend, scriptSpend],
  });

  equal(result.err.message, 'ExpectedValidMusig2PublicNonce', 'Error');
  equal(result.err.cause.participant_key, blamed.participant_key, 'Blame');

  return;
});

test('A signature that is not for the key of the session is not used', () => {
  const result = musig2Signatures({
    input,
    sessions: [{...keySpend, public_key: signers[0].public_key.slice(2)}],
  });

  equal(result.err.message, 'UnexpectedInvalidMusig2Signature', 'Error');
  equal(result.key_spend_sig, undefined, 'No signature is made');

  return;
});
