const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {aggregateNonces} = require('./../../musig2');
const {deterministicSign} = require('./../../musig2');
const {isValidPartialSignature} = require('./../../musig2');
const vectors = require('./../fixtures/bip327_det_sign_vectors');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keys = vectors.pubkeys.map(hexAsBuffer);
const maybe = hex => hex === null ? undefined : hexAsBuffer(hex);
const messages = vectors.msgs.map(hexAsBuffer);

// The BIP 327 errors map to errors and the signer at fault
const errors = {
  'The signer\'s pubkey must be included in the list of pubkeys.':
    'ExpectedSignerPublicKeyInMusig2PublicKeys',
  'The tweak must be less than n.': 'ExpectedMusig2TweakLessThanCurveOrder',
  aggothernonce: 'ExpectedValidMusig2AggregateOtherNonce',
  pubkey: 'ExpectedValidMusig2PublicKey',
};

const argsOf = n => ({
  aggregate_other_nonce: hexAsBuffer(n.aggothernonce),
  message: messages[n.msg_index],
  private_key: hexAsBuffer(vectors.sk),
  public_keys: n.key_indices.map(i => keys[i]),
  random: maybe(n.rand),
  tweaks: n.tweaks.map((tweak, i) => ({
    is_xonly: n.is_xonly[i],
    tweak: hexAsBuffer(tweak),
  })),
});

const [first] = vectors.valid_test_cases;

// Test scenarios
const tests = [
  ...vectors.valid_test_cases.map((n, i) => ({
    args: argsOf(n),
    msg: `BIP 327 deterministic sign valid test vector ${i}`,
    result: {
      partial_signature: n.expected[1].toLowerCase(),
      public_nonce: n.expected[0].toLowerCase(),
    },
    signer: n.signer_index,
  })),
  ...vectors.error_test_cases.map((n, i) => ({
    args: argsOf(n),
    err: errors[n.error.message || n.error.contrib],
    msg: `BIP 327 deterministic sign error test vector ${i}: ${n.comment}`,
    signer: n.error.signer,
  })),
  {
    args: {...argsOf(first), random: hexAsBuffer('00')},
    err: 'ExpectedValidRandomBytesForMusig2DeterministicSign',
    msg: 'Random bytes are 32 bytes when given',
  },
  {
    args: {...argsOf(first), private_key: hexAsBuffer(vectors.sk).subarray(1)},
    err: 'ExpectedValidMusig2PrivateKey',
    msg: 'A private key is 32 bytes',
  },
  {
    args: {...argsOf(first), private_key: Buffer.alloc(32)},
    err: 'ExpectedValidMusig2PrivateKey',
    msg: 'A private key is not zero',
  },
  {
    args: {
      ...argsOf(first),
      aggregate_other_nonce: hexAsBuffer(first.aggothernonce).subarray(1),
    },
    err: 'ExpectedValidMusig2AggregateOtherNonce',
    msg: 'The aggregate nonce of the other signers is 66 bytes',
  },
];

// Run the tests
tests.forEach(({args, err, msg, result, signer}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => deterministicSign(args), error => {
        equal(error.message, err, 'Got expected error');

        if (signer !== undefined && signer !== null) {
          equal(error.cause.signer, signer, 'Got expected signer at fault');
        }

        return true;
      });

      return;
    }

    const signed = deterministicSign(args);

    equal(bufferAsHex(signed.public_nonce), result.public_nonce, 'Nonce');
    equal(bufferAsHex(signed.partial_signature), result.partial_signature);

    const {aggregate_nonce} = aggregateNonces({
      public_nonces: [args.aggregate_other_nonce, signed.public_nonce],
    });

    // The partial signature is valid for the nonce that it made
    const {is_valid} = isValidPartialSignature({
      aggregate_nonce,
      message: args.message,
      partial_signature: signed.partial_signature,
      public_key: args.public_keys[signer],
      public_keys: args.public_keys,
      public_nonce: signed.public_nonce,
      tweaks: args.tweaks,
    });

    equal(is_valid, true, 'Partial signature is valid');

    return;
  });
});
