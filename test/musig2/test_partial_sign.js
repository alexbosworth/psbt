const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {aggregateNonces} = require('./../../musig2');
const {isValidPartialSignature} = require('./../../musig2');
const {partialSign} = require('./../../musig2');
const signVectors = require('./../fixtures/bip327_sign_verify_vectors');
const tweakVectors = require('./../fixtures/bip327_tweak_vectors');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const sign = signVectors;
const tweak = tweakVectors;

// The BIP 327 errors map to errors and the signer at fault
const errors = {
  'Public key does not match nonce_gen argument':
    'ExpectedMusig2SecretNonceForSigningKey',
  'The signer\'s pubkey must be included in the list of pubkeys.':
    'ExpectedSignerPublicKeyInMusig2PublicKeys',
  'The tweak must be less than n.': 'ExpectedMusig2TweakLessThanCurveOrder',
  aggnonce: 'ExpectedValidMusig2AggregateNonce',
  'first secnonce value is out of range.':
    'ExpectedValidFirstMusig2SecretNonce',
  pubkey: 'ExpectedValidMusig2PublicKey',
  'second secnonce value is out of range.':
    'ExpectedValidSecondMusig2SecretNonce',
};

// Test scenarios
const tests = [
  ...sign.valid_test_cases.map((n, i) => ({
    args: {
      aggregate_nonce: sign.aggnonces[n.aggnonce_index],
      message: sign.msgs[n.msg_index],
      private_key: sign.sk,
      public_keys: n.key_indices.map(i => sign.pubkeys[i]),
      secret_nonce: sign.secnonces[0],
      tweaks: [],
    },
    msg: `BIP 327 sign valid test vector ${i}`,
    nonces: n.nonce_indices.map(i => sign.pnonces[i]),
    result: {partial_signature: n.expected},
    signer: n.signer_index,
  })),
  ...sign.sign_error_test_cases.map((n, i) => ({
    args: {
      aggregate_nonce: sign.aggnonces[n.aggnonce_index],
      message: sign.msgs[n.msg_index],
      private_key: sign.sk,
      public_keys: n.key_indices.map(i => sign.pubkeys[i]),
      secret_nonce: sign.secnonces[n.secnonce_index],
      tweaks: [],
    },
    err: errors[n.error.message || n.error.contrib],
    msg: `BIP 327 sign error test vector ${i}: ${n.comment}`,
    signer: n.error.signer,
  })),
  ...tweak.valid_test_cases.map((n, i) => ({
    args: {
      aggregate_nonce: tweak.aggnonce,
      message: tweak.msg,
      private_key: tweak.sk,
      public_keys: n.key_indices.map(i => tweak.pubkeys[i]),
      secret_nonce: tweak.secnonce,
      tweaks: n.tweak_indices.map((index, j) => ({
        is_xonly: n.is_xonly[j],
        tweak: tweak.tweaks[index],
      })),
    },
    msg: `BIP 327 tweak valid test vector ${i}: ${n.comment}`,
    nonces: n.nonce_indices.map(i => tweak.pnonces[i]),
    result: {partial_signature: n.expected},
    signer: n.signer_index,
  })),
  ...tweak.error_test_cases.map((n, i) => ({
    args: {
      aggregate_nonce: tweak.aggnonce,
      message: tweak.msg,
      private_key: tweak.sk,
      public_keys: n.key_indices.map(i => tweak.pubkeys[i]),
      secret_nonce: tweak.secnonce,
      tweaks: n.tweak_indices.map((index, j) => ({
        is_xonly: n.is_xonly[j],
        tweak: tweak.tweaks[index],
      })),
    },
    err: errors[n.error.message],
    msg: `BIP 327 tweak error test vector ${i}: ${n.comment}`,
  })),
  {
    args: {
      aggregate_nonce: sign.aggnonces[0],
      message: sign.msgs[0],
      private_key: sign.sk,
      public_keys: sign.pubkeys.slice(0, 3),
      secret_nonce: sign.secnonces[0].slice(2),
      tweaks: [],
    },
    err: 'ExpectedValidMusig2SecretNonce',
    msg: 'A secret nonce is 97 bytes',
  },
  {
    args: {
      aggregate_nonce: sign.aggnonces[0].slice(2),
      message: sign.msgs[0],
      private_key: sign.sk,
      public_keys: sign.pubkeys.slice(0, 3),
      secret_nonce: sign.secnonces[0],
      tweaks: [],
    },
    err: 'ExpectedValidMusig2AggregateNonce',
    msg: 'An aggregate nonce is 66 bytes',
  },
  {
    args: {
      aggregate_nonce: sign.aggnonces[0],
      message: sign.msgs[0],
      private_key: sign.sk.slice(2),
      public_keys: sign.pubkeys.slice(0, 3),
      secret_nonce: sign.secnonces[0],
      tweaks: [],
    },
    err: 'ExpectedValidMusig2PrivateKey',
    msg: 'A private key is 32 bytes',
  },
  {
    args: {
      aggregate_nonce: sign.aggnonces[0],
      message: sign.msgs[0],
      private_key: '00'.repeat(32),
      public_keys: sign.pubkeys.slice(0, 3),
      secret_nonce: sign.secnonces[0],
      tweaks: [],
    },
    err: 'ExpectedValidMusig2PrivateKey',
    msg: 'A private key is not zero',
  },
  {
    args: {
      aggregate_nonce: sign.aggnonces[0],
      message: sign.msgs[0],
      private_key: 'ff'.repeat(32),
      public_keys: sign.pubkeys.slice(0, 3),
      secret_nonce: sign.secnonces[0],
      tweaks: [],
    },
    err: 'ExpectedValidMusig2PrivateKey',
    msg: 'A private key is less than the order of the curve',
  },
];

// Arguments are given as hex and passed as buffers
const asBuffers = args => ({
  aggregate_nonce: hexAsBuffer(args.aggregate_nonce),
  message: hexAsBuffer(args.message),
  private_key: hexAsBuffer(args.private_key),
  public_keys: args.public_keys.map(hexAsBuffer),
  secret_nonce: hexAsBuffer(args.secret_nonce),
  tweaks: args.tweaks.map(n => ({
    is_xonly: n.is_xonly,
    tweak: hexAsBuffer(n.tweak),
  })),
});

// Run the tests
tests.forEach(({args, err, msg, nonces, result, signer}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => partialSign(asBuffers(args)), error => {
        equal(error.message, err, 'Got expected error');

        // An invalid contribution names the signer at fault
        if (signer !== undefined && signer !== null) {
          equal(error.cause.signer, signer, 'Got expected signer at fault');
        }

        return true;
      });

      return;
    }

    const signing = asBuffers(args);

    const {partial_signature} = partialSign(signing);

    equal(
      bufferAsHex(partial_signature),
      result.partial_signature.toLowerCase(),
      'Got expected partial signature'
    );

    // The secret nonce is erased once it is used to sign
    equal(signing.secret_nonce.subarray(0, 64).every(n => !n), true, 'Wipe');

    throws(
      () => partialSign(signing),
      new Error('ExpectedValidFirstMusig2SecretNonce'),
      'A secret nonce cannot sign twice'
    );

    // The nonces of the vector aggregate to the vector's aggregate nonce
    const {aggregate_nonce} = aggregateNonces({
      public_nonces: nonces.map(hexAsBuffer),
    });

    equal(bufferAsHex(aggregate_nonce), args.aggregate_nonce.toLowerCase());

    const verify = asBuffers(args);

    const {is_valid} = isValidPartialSignature({
      aggregate_nonce,
      message: verify.message,
      partial_signature,
      public_key: verify.public_keys[signer],
      public_keys: verify.public_keys,
      public_nonce: hexAsBuffer(nonces[signer]),
      tweaks: verify.tweaks,
    });

    equal(is_valid, true, 'Partial signature is valid');

    return;
  });
});
