const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {aggregateNonces} = require('./../../musig2');
const vectors = require('./../fixtures/bip327_nonce_agg_vectors');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const nonces = vectors.pnonces.map(hexAsBuffer);

// Test scenarios
const tests = [
  ...vectors.valid_test_cases.map((n, i) => ({
    args: {public_nonces: n.pnonce_indices.map(i => nonces[i])},
    msg: `BIP 327 nonce aggregation valid test vector ${i}`,
    result: {aggregate_nonce: n.expected.toLowerCase()},
  })),
  ...vectors.error_test_cases.map((n, i) => ({
    args: {public_nonces: n.pnonce_indices.map(i => nonces[i])},
    err: 'ExpectedValidMusig2PublicNonce',
    msg: `BIP 327 nonce aggregation error test vector ${i}: ${n.comment}`,
    signer: n.error.signer,
  })),
  {
    args: {public_nonces: [nonces[0]]},
    msg: 'A single nonce aggregates to itself',
    result: {aggregate_nonce: bufferAsHex(nonces[0])},
  },
  {
    args: {public_nonces: [nonces[0], nonces[1].subarray(1)]},
    err: 'ExpectedValidMusig2PublicNonce',
    msg: 'A public nonce is 66 bytes',
    signer: 1,
  },
  {
    args: {public_nonces: ['nonce']},
    err: 'ExpectedValidMusig2PublicNonce',
    msg: 'A public nonce is a buffer',
    signer: 0,
  },
];

// Run the tests
tests.forEach(({args, err, msg, result, signer}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => aggregateNonces(args), error => {
        equal(error.message, err, 'Got expected error');
        equal(error.cause.signer, signer, 'Got expected signer at fault');

        return true;
      });

      return;
    }

    const {aggregate_nonce} = aggregateNonces(args);

    equal(bufferAsHex(aggregate_nonce), result.aggregate_nonce, 'Aggregated');

    return;
  });
});
