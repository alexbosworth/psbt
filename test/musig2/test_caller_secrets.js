const {equal} = require('node:assert').strict;
const test = require('node:test');

const {deterministicSign} = require('./../../musig2');
const {generateNonce} = require('./../../musig2');
const multiplySecret = require('./../../musig2/multiply_secret');
const {partialSign} = require('./../../musig2');
const signVectors = require('./../fixtures/bip327_sign_verify_vectors');
const detVectors = require('./../fixtures/bip327_det_sign_vectors');
const taprootTweakedKey = require('./../../signatures/taproot_tweaked_key');
const tweakVectors = require('./../fixtures/bip327_tweak_vectors');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');

// Secrets that a caller gives are wiped by the caller, not by these methods
test('A private key given to sign with is not wiped', () => {
  const [valid] = signVectors.valid_test_cases;

  const privateKey = hexAsBuffer(signVectors.sk);

  partialSign({
    aggregate_nonce: hexAsBuffer(signVectors.aggnonces[valid.aggnonce_index]),
    message: hexAsBuffer(signVectors.msgs[valid.msg_index]),
    private_key: privateKey,
    public_keys: valid.key_indices.map(i => {
      return hexAsBuffer(signVectors.pubkeys[i]);
    }),
    secret_nonce: hexAsBuffer(signVectors.secnonces[0]),
    tweaks: [],
  });

  equal(privateKey.toString('hex'), signVectors.sk.toLowerCase(), 'Kept');

  // A key that is negated to sign is not wiped either
  const [tweaked] = tweakVectors.valid_test_cases.filter(n => {
    return n.tweak_indices.length;
  });

  const tweakKey = hexAsBuffer(tweakVectors.sk);

  partialSign({
    aggregate_nonce: hexAsBuffer(tweakVectors.aggnonce),
    message: hexAsBuffer(tweakVectors.msg),
    private_key: tweakKey,
    public_keys: tweaked.key_indices.map(i => {
      return hexAsBuffer(tweakVectors.pubkeys[i]);
    }),
    secret_nonce: hexAsBuffer(tweakVectors.secnonce),
    tweaks: tweaked.tweak_indices.map((i, j) => ({
      is_xonly: tweaked.is_xonly[j],
      tweak: hexAsBuffer(tweakVectors.tweaks[i]),
    })),
  });

  equal(tweakKey.toString('hex'), tweakVectors.sk.toLowerCase(), 'Kept');

  return;
});

test('Keys and random bytes given to make a nonce are not wiped', () => {
  const privateKey = hexAsBuffer('01'.repeat(32));
  const random = hexAsBuffer('02'.repeat(32));

  generateNonce({
    random,
    private_key: privateKey,
    public_key: hexAsBuffer(signVectors.pubkeys[0]),
  });

  equal(privateKey.toString('hex'), '01'.repeat(32), 'Key is kept');
  equal(random.toString('hex'), '02'.repeat(32), 'Random bytes are kept');

  // Random bytes are not wiped when there is no private key to mix in
  generateNonce({random, public_key: hexAsBuffer(signVectors.pubkeys[0])});

  equal(random.toString('hex'), '02'.repeat(32), 'Random bytes are kept');

  return;
});

test('Keys and random bytes given to sign deterministically are kept', () => {
  const [valid] = detVectors.valid_test_cases.filter(n => !!n.rand);

  const privateKey = hexAsBuffer(detVectors.sk);
  const random = hexAsBuffer(valid.rand);

  deterministicSign({
    random,
    aggregate_other_nonce: hexAsBuffer(valid.aggothernonce),
    message: hexAsBuffer(detVectors.msgs[valid.msg_index]),
    private_key: privateKey,
    public_keys: valid.key_indices.map(i => {
      return hexAsBuffer(detVectors.pubkeys[i]);
    }),
    tweaks: [],
  });

  equal(privateKey.toString('hex'), detVectors.sk.toLowerCase(), 'Key kept');
  equal(random.toString('hex'), valid.rand.toLowerCase(), 'Random kept');

  return;
});

test('A secret multiplied by a factor is not wiped', () => {
  const secret = hexAsBuffer('03'.repeat(32));

  [1n, 2n, 5n].forEach(factor => multiplySecret({factor, secret}));

  equal(secret.toString('hex'), '03'.repeat(32), 'Secret is kept');

  return;
});

test('An internal key that is tweaked is not wiped', () => {
  // Keys with an even and an odd public key
  ['01', '03'].forEach(byte => {
    const privateKey = hexAsBuffer(byte.repeat(32));

    taprootTweakedKey({private_key: privateKey});

    equal(privateKey.toString('hex'), byte.repeat(32), 'Key is kept');

    return;
  });

  return;
});
