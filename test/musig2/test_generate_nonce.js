const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {generateNonce} = require('./../../musig2');
const vectors = require('./../fixtures/bip327_nonce_gen_vectors');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const maybe = hex => hex === null ? undefined : hexAsBuffer(hex);
const publicKey = vectors.test_cases[0].pk;
const random = vectors.test_cases[0].rand_;

// Test scenarios
const tests = [
  ...vectors.test_cases.map((n, i) => ({
    args: {
      aggregate_key: maybe(n.aggpk),
      extra: maybe(n.extra_in),
      message: maybe(n.msg),
      private_key: maybe(n.sk),
      public_key: hexAsBuffer(n.pk),
      random: hexAsBuffer(n.rand_),
    },
    msg: `BIP 327 nonce generation test vector ${i}`,
    result: {
      public_nonce: n.expected_pubnonce.toLowerCase(),
      secret_nonce: n.expected_secnonce.toLowerCase(),
    },
  })),
  {
    args: {public_key: hexAsBuffer(publicKey)},
    err: 'ExpectedRandomBytesToGenerateMusig2Nonce',
    msg: 'Random bytes are needed to generate a nonce',
  },
  {
    args: {
      public_key: hexAsBuffer(publicKey),
      random: hexAsBuffer(random).subarray(1),
    },
    err: 'ExpectedRandomBytesToGenerateMusig2Nonce',
    msg: 'Random bytes are 32 bytes',
  },
  {
    args: {random: hexAsBuffer(random)},
    err: 'ExpectedCompressedPublicKeyToGenerateMusig2Nonce',
    msg: 'A public key is needed to generate a nonce',
  },
  {
    args: {
      public_key: hexAsBuffer(publicKey).subarray(1),
      random: hexAsBuffer(random),
    },
    err: 'ExpectedCompressedPublicKeyToGenerateMusig2Nonce',
    msg: 'The public key is a compressed public key',
  },
  {
    args: {
      private_key: hexAsBuffer(random).subarray(1),
      public_key: hexAsBuffer(publicKey),
      random: hexAsBuffer(random),
    },
    err: 'ExpectedValidPrivateKeyToGenerateMusig2Nonce',
    msg: 'A private key is 32 bytes',
  },
  {
    args: {
      aggregate_key: hexAsBuffer(publicKey),
      public_key: hexAsBuffer(publicKey),
      random: hexAsBuffer(random),
    },
    err: 'ExpectedValidAggregateKeyToGenerateMusig2Nonce',
    msg: 'An aggregate key is an x only key',
  },
];

// Run the tests
tests.forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => generateNonce(args), new Error(err), 'Got expected error');

      return;
    }

    const nonce = generateNonce(args);

    equal(bufferAsHex(nonce.public_nonce), result.public_nonce, 'Public');
    equal(bufferAsHex(nonce.secret_nonce), result.secret_nonce, 'Secret');

    return;
  });
});
