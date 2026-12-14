const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const crypto = require('node:crypto');
const {mock} = require('node:test');

const signVectors = require('./../fixtures/bip327_sign_verify_vectors');

const curveOrder = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';
const generator = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const hexAsBuffer = hex => Buffer.from(hex, 'hex');

// Load a fresh copy of a module, with some of its dependencies replaced
const withStubs = (path, stubs) => {
  const resolved = require.resolve(path);
  const saved = new Map();

  Object.keys(stubs).forEach(dependency => {
    const id = require.resolve(dependency);

    saved.set(id, require.cache[id]);

    require.cache[id] = {id, exports: stubs[dependency], filename: id};

    return;
  });

  delete require.cache[resolved];

  const loaded = require(resolved);

  // The real modules are put back for the other tests
  delete require.cache[resolved];

  saved.forEach((entry, id) => {
    if (!entry) {
      return delete require.cache[id];
    }

    return require.cache[id] = entry;
  });

  return loaded;
};

// A tagged hash that is always zero
const zeroHash = () => ({hash: Buffer.alloc(32)});

test('An aggregate key of infinity is rejected', () => {
  const aggregateKeys = withStubs('./../../musig2/aggregate_keys', {
    './../../musig2/multiply_point': () => ({point: null}),
  });

  throws(
    () => aggregateKeys({
      public_keys: signVectors.pubkeys.slice(0, 2).map(hexAsBuffer),
      tweaks: [],
    }),
    new Error('UnexpectedInfinityForMusig2AggregateKey'),
    'Infinity is not an aggregate key'
  );

  return;
});

test('A zero secret nonce is rejected when generating a nonce', () => {
  const generateNonce = withStubs('./../../musig2/generate_nonce', {
    './../../musig2/tagged_hash': zeroHash,
  });

  throws(
    () => generateNonce({
      public_key: hexAsBuffer(signVectors.pubkeys[0]),
      random: Buffer.alloc(32),
    }),
    new Error('UnexpectedZeroMusig2SecretNonce'),
    'A zero nonce is not used'
  );

  return;
});

test('A zero secret nonce is rejected when signing deterministically', () => {
  const deterministicSign = withStubs('./../../musig2/deterministic_sign', {
    './../../musig2/tagged_hash': zeroHash,
  });

  throws(
    () => deterministicSign({
      aggregate_other_nonce: hexAsBuffer(signVectors.pnonces[1]),
      message: Buffer.alloc(32),
      private_key: hexAsBuffer(signVectors.sk),
      public_keys: signVectors.pubkeys.slice(0, 2).map(hexAsBuffer),
      tweaks: [],
    }),
    new Error('UnexpectedZeroMusig2SecretNonce'),
    'A zero nonce is not used'
  );

  return;
});

test('A partial signature that fails its check is not returned', () => {
  const partialSign = withStubs('./../../musig2/partial_sign', {
    './../../musig2/is_valid_partial_signature': () => ({is_valid: false}),
  });

  const [valid] = signVectors.valid_test_cases;

  const aggregateNonce = signVectors.aggnonces[valid.aggnonce_index];
  const publicKeys = valid.key_indices.map(i => signVectors.pubkeys[i]);

  throws(
    () => partialSign({
      aggregate_nonce: hexAsBuffer(aggregateNonce),
      message: hexAsBuffer(signVectors.msgs[valid.msg_index]),
      private_key: hexAsBuffer(signVectors.sk),
      public_keys: publicKeys.map(hexAsBuffer),
      secret_nonce: hexAsBuffer(signVectors.secnonces[0]),
      tweaks: [],
    }),
    new Error('UnexpectedInvalidMusig2PartialSignature'),
    'A faulty partial signature is not returned'
  );

  return;
});

test('A BIP 32 child key that is not valid is rejected', () => {
  const digests = [
    // The tweak is not less than the order of the curve
    Buffer.concat([hexAsBuffer(curveOrder), Buffer.alloc(32)]),
    // The tweak adds to the point at infinity
    Buffer.concat([
      hexAsBuffer(curveOrder.replace(/41$/, '40')),
      Buffer.alloc(32),
    ]),
  ];

  digests.forEach(digest => {
    const hmac = mock.method(crypto, 'createHmac', () => ({
      digest: () => digest,
      update: function () {
        return this;
      },
    }));

    const derivePublicKey = withStubs('./../../bip32/derive_public_key', {});

    hmac.mock.restore();

    throws(
      () => derivePublicKey({
        chain_code: Buffer.alloc(32),
        path: 'm/0',
        public_key: hexAsBuffer(generator),
      }),
      new Error('UnexpectedInvalidChildPublicKey'),
      'An invalid child key is rejected'
    );

    return;
  });

  // The real module derives keys
  const {derivePublicKey} = require('./../../bip32');

  const {public_key} = derivePublicKey({
    chain_code: Buffer.alloc(32),
    path: 'm/0',
    public_key: hexAsBuffer(generator),
  });

  equal(public_key.length, 33, 'Real module derives a key');

  return;
});

test('A zero sum while multiplying a secret is rejected', () => {
  const tiny = require('tiny-secp256k1');

  const multiplySecret = withStubs('./../../musig2/multiply_secret', {
    'tiny-secp256k1': {...tiny, privateAdd: () => null},
  });

  throws(
    () => multiplySecret({factor: 2n, secret: Buffer.alloc(32, 1)}),
    new Error('UnexpectedZeroMusig2SecretProduct'),
    'A zero product is not used'
  );

  return;
});

test('Partial signature terms of zero add nothing', () => {
  const [valid] = signVectors.valid_test_cases;

  const args = {
    aggregate_nonce: hexAsBuffer(signVectors.aggnonces[valid.aggnonce_index]),
    message: hexAsBuffer(signVectors.msgs[valid.msg_index]),
    private_key: hexAsBuffer(signVectors.sk),
    public_keys: valid.key_indices.map(i => {
      return hexAsBuffer(signVectors.pubkeys[i]);
    }),
    tweaks: [],
  };

  const tiny = require('tiny-secp256k1');

  // Zero products, then a sum of zero
  const zeroTerms = withStubs('./../../musig2/partial_sign', {
    './../../musig2/is_valid_partial_signature': () => ({is_valid: true}),
    './../../musig2/multiply_secret': () => ({}),
  });

  const onlyNonce = zeroTerms({
    ...args,
    secret_nonce: hexAsBuffer(signVectors.secnonces[0]),
  });

  equal(onlyNonce.partial_signature.length, 32, 'Signature of only a nonce');

  let products = 0;

  // Adding the second product gives zero, as if it negated the first term
  const zeroSum = withStubs('./../../musig2/partial_sign', {
    './../../musig2/is_valid_partial_signature': () => ({is_valid: true}),
    './../../musig2/multiply_secret': () => {
      products++;

      return products === 1 ? {} : {product: Buffer.alloc(32, 1)};
    },
    'tiny-secp256k1': {...tiny, privateAdd: () => null},
  });

  const {partial_signature} = zeroSum({
    ...args,
    secret_nonce: hexAsBuffer(signVectors.secnonces[0]),
  });

  equal(partial_signature.equals(Buffer.alloc(32)), true, 'Zero sum');

  return;
});

test('A partial signature check of infinity on both sides holds', () => {
  const [valid] = signVectors.valid_test_cases;

  // Every point is infinity, as the check's sides would be if s were zero
  // and the signer's nonce were the negation of its key term
  const isValidPartialSignature = withStubs(
    './../../musig2/is_valid_partial_signature',
    {
      './../../musig2/add_points': () => ({point: null}),
      './../../musig2/multiply_point': () => ({point: null}),
    }
  );

  const signer = valid.signer_index;
  const nonce = signVectors.pnonces[valid.nonce_indices[signer]];

  const {is_valid} = isValidPartialSignature({
    aggregate_nonce: hexAsBuffer(signVectors.aggnonces[valid.aggnonce_index]),
    message: hexAsBuffer(signVectors.msgs[valid.msg_index]),
    partial_signature: hexAsBuffer(valid.expected),
    public_key: hexAsBuffer(signVectors.pubkeys[valid.key_indices[signer]]),
    public_keys: valid.key_indices.map(i => {
      return hexAsBuffer(signVectors.pubkeys[i]);
    }),
    public_nonce: hexAsBuffer(nonce),
    tweaks: [],
  });

  // BIP 327 compares the points, and infinity equals infinity
  equal(is_valid, true, 'Infinity on both sides is equal');

  return;
});
