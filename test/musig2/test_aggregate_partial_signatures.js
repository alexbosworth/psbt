const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {verifySchnorr} = require('tiny-secp256k1');

const {aggregateKeys} = require('./../../musig2');
const {aggregateNonces} = require('./../../musig2');
const {aggregatePartialSignatures} = require('./../../musig2');
const vectors = require('./../fixtures/bip327_sig_agg_vectors');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keys = vectors.pubkeys.map(hexAsBuffer);
const message = hexAsBuffer(vectors.msg);
const nonces = vectors.pnonces.map(hexAsBuffer);
const signatures = vectors.psigs.map(hexAsBuffer);
const tweaks = vectors.tweaks.map(hexAsBuffer);

const argsOf = n => ({
  message,
  aggregate_nonce: aggregateNonces({
    public_nonces: n.nonce_indices.map(i => nonces[i]),
  }).aggregate_nonce,
  partial_signatures: n.psig_indices.map(i => signatures[i]),
  public_keys: n.key_indices.map(i => keys[i]),
  tweaks: n.tweak_indices.map((index, i) => ({
    is_xonly: n.is_xonly[i],
    tweak: tweaks[index],
  })),
});

const [first] = vectors.valid_test_cases;

// Test scenarios
const tests = [
  ...vectors.valid_test_cases.map((n, i) => ({
    args: argsOf(n),
    msg: `BIP 327 signature aggregation valid test vector ${i}`,
    nonce: n.aggnonce.toLowerCase(),
    result: {signature: n.expected.toLowerCase()},
  })),
  ...vectors.error_test_cases.map((n, i) => ({
    args: argsOf(n),
    err: 'ExpectedValidMusig2PartialSignature',
    msg: `BIP 327 signature aggregation error test vector ${i}`,
    signer: n.error.signer,
  })),
  {
    args: {
      ...argsOf(first),
      partial_signatures: [signatures[0], signatures[1].subarray(1)],
    },
    err: 'ExpectedValidMusig2PartialSignature',
    msg: 'A partial signature is 32 bytes',
    signer: 1,
  },
];

// Run the tests
tests.forEach(({args, err, msg, nonce, result, signer}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => aggregatePartialSignatures(args), error => {
        equal(error.message, err, 'Got expected error');
        equal(error.cause.signer, signer, 'Got expected signer at fault');

        return true;
      });

      return;
    }

    equal(bufferAsHex(args.aggregate_nonce), nonce, 'Got aggregate nonce');

    const {signature} = aggregatePartialSignatures(args);

    equal(bufferAsHex(signature), result.signature, 'Got signature');

    const {point} = aggregateKeys({
      public_keys: args.public_keys,
      tweaks: args.tweaks,
    });

    // The signature is a valid BIP 340 signature for the aggregate key
    equal(verifySchnorr(message, point.subarray(1), signature), true);

    return;
  });
});
