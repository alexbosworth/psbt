const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const {randomBytes} = require('node:crypto');
const test = require('node:test');

const multiplySecret = require('./../../musig2/multiply_secret');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {from} = Buffer;
const n = BigInt(
  '0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141'
);
const scalarAsBuffer = scalar => {
  return from(scalar.toString(16).padStart(64, '0'), 'hex');
};

test('A secret times a public factor is the product modulo the order', () => {
  for (let i = 0; i < 64; i++) {
    const secret = (bufferAsScalar(randomBytes(32)) % (n - 1n)) + 1n;
    const factor = bufferAsScalar(randomBytes(32 + (i % 2)));

    const {product} = multiplySecret({
      factor,
      secret: scalarAsBuffer(secret),
    });

    equal(bufferAsScalar(product), (secret * factor) % n, 'Got product');
  }

  return;
});

test('Factors of zero, one and the order', () => {
  const secret = from('07'.repeat(32), 'hex');

  deepEqual(multiplySecret({secret, factor: 0n}), {}, 'Zero is no product');
  deepEqual(multiplySecret({secret, factor: n}), {}, 'Order is zero');

  equal(
    multiplySecret({secret, factor: 1n}).product.equals(secret),
    true,
    'One is the secret'
  );

  equal(
    bufferAsScalar(multiplySecret({secret, factor: -1n}).product),
    n - bufferAsScalar(secret),
    'A negative factor is taken modulo the order'
  );

  return;
});
