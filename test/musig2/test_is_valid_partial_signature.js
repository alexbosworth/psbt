const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {aggregateNonces} = require('./../../musig2');
const {isValidPartialSignature} = require('./../../musig2');
const vectors = require('./../fixtures/bip327_sign_verify_vectors');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keys = vectors.pubkeys.map(hexAsBuffer);
const messages = vectors.msgs.map(hexAsBuffer);
const nonces = vectors.pnonces.map(hexAsBuffer);

// The BIP 327 errors map to errors and the signer at fault
const errors = {
  pubkey: 'ExpectedValidMusig2PublicKey',
  pubnonce: 'ExpectedValidMusig2PublicNonce',
};

// Verify a partial signature as BIP 327 PartialSigVerify does
const verify = ({message, public_keys, public_nonces, signature, signer}) => {
  const {aggregate_nonce} = aggregateNonces({public_nonces});

  return isValidPartialSignature({
    aggregate_nonce,
    message,
    public_keys,
    partial_signature: signature,
    public_key: public_keys[signer],
    public_nonce: public_nonces[signer],
    tweaks: [],
  });
};

// A valid partial signature of signer 0 in the first sign test vector
const valid = vectors.valid_test_cases[0];

// Test scenarios
const tests = [
  ...vectors.valid_test_cases.map((n, i) => ({
    args: {
      message: messages[n.msg_index],
      public_keys: n.key_indices.map(i => keys[i]),
      public_nonces: n.nonce_indices.map(i => nonces[i]),
      signature: hexAsBuffer(n.expected),
      signer: n.signer_index,
    },
    msg: `BIP 327 verify valid test vector ${i}`,
    result: {is_valid: true},
  })),
  ...vectors.verify_fail_test_cases.map((n, i) => ({
    args: {
      message: messages[n.msg_index],
      public_keys: n.key_indices.map(i => keys[i]),
      public_nonces: n.nonce_indices.map(i => nonces[i]),
      signature: hexAsBuffer(n.sig),
      signer: n.signer_index,
    },
    msg: `BIP 327 verify fail test vector ${i}: ${n.comment}`,
    result: {is_valid: false},
  })),
  ...vectors.verify_error_test_cases.map((n, i) => ({
    args: {
      message: messages[n.msg_index],
      public_keys: n.key_indices.map(i => keys[i]),
      public_nonces: n.nonce_indices.map(i => nonces[i]),
      signature: hexAsBuffer(n.sig),
      signer: n.signer_index,
    },
    err: errors[n.error.contrib],
    msg: `BIP 327 verify error test vector ${i}: ${n.comment}`,
    signer: n.error.signer,
  })),
  {
    args: {
      message: messages[1],
      public_keys: valid.key_indices.map(i => keys[i]),
      public_nonces: valid.nonce_indices.map(i => nonces[i]),
      signature: hexAsBuffer(valid.expected),
      signer: valid.signer_index,
    },
    msg: 'A partial signature of another message is not valid',
    result: {is_valid: false},
  },
  {
    args: {
      message: messages[valid.msg_index],
      public_keys: valid.key_indices.map(i => keys[i]),
      public_nonces: valid.nonce_indices.map(i => nonces[i]),
      signature: hexAsBuffer(valid.expected).subarray(1),
      signer: valid.signer_index,
    },
    err: 'ExpectedValidMusig2PartialSignature',
    msg: 'A partial signature is 32 bytes',
  },
];

// Run the tests
tests.forEach(({args, err, msg, result, signer}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => verify(args), error => {
        equal(error.message, err, 'Got expected error');

        if (signer !== undefined) {
          equal(error.cause.signer, signer, 'Got expected signer at fault');
        }

        return true;
      });

      return;
    }

    equal(verify(args).is_valid, result.is_valid, 'Got expected validity');

    return;
  });
});

// The signer's own nonce and key are checked when they were not aggregated
test('The signer nonce and key are checked', () => {
  const args = {
    aggregate_nonce: hexAsBuffer(vectors.aggnonces[0]),
    message: messages[0],
    partial_signature: hexAsBuffer(valid.expected),
    public_key: keys[0],
    public_keys: [keys[0], keys[1], keys[2]],
    public_nonce: nonces[0],
    tweaks: [],
  };

  equal(isValidPartialSignature(args).is_valid, true, 'Valid as given');

  throws(
    () => isValidPartialSignature({...args, public_nonce: nonces[4]}),
    new Error('ExpectedValidMusig2PublicNonce'),
    'The public nonce has to be valid points'
  );

  throws(
    () => isValidPartialSignature({
      ...args,
      public_nonce: nonces[0].subarray(1),
    }),
    new Error('ExpectedValidMusig2PublicNonce'),
    'The public nonce has to be 66 bytes'
  );

  throws(
    () => isValidPartialSignature({...args, public_key: keys[3]}),
    new Error('ExpectedValidMusig2SignerPublicKey'),
    'The signer public key has to be valid'
  );

  throws(
    () => isValidPartialSignature({...args, public_key: keys[3].subarray(1)}),
    new Error('ExpectedValidMusig2SignerPublicKey'),
    'The signer public key has to be a compressed key'
  );

  throws(
    () => isValidPartialSignature({...args, public_keys: [keys[1], keys[2]]}),
    new Error('ExpectedSignerPublicKeyInMusig2PublicKeys'),
    'The signer public key has to be one of the keys'
  );

  return;
});
