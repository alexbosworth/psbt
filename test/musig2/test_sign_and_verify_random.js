const {equal} = require('node:assert').strict;
const {createHash} = require('node:crypto');
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {pointFromScalar} = require('tiny-secp256k1');
const {verifySchnorr} = require('tiny-secp256k1');

const addPoints = require('./../../musig2/add_points');
const multiplyPoint = require('./../../musig2/multiply_point');
const taggedHash = require('./../../musig2/tagged_hash');

const {aggregateKeys} = require('./../../musig2');
const {aggregateNonces} = require('./../../musig2');
const {aggregatePartialSignatures} = require('./../../musig2');
const {deterministicSign} = require('./../../musig2');
const {generateNonce} = require('./../../musig2');
const {isValidPartialSignature} = require('./../../musig2');
const {partialSign} = require('./../../musig2');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {concat} = Buffer;
const {from} = Buffer;
const generator = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const iterations = 24;

// Random looking bytes from a counter, so every run checks the same cases
let counter = 0;

const randomBytes = size => {
  const hashes = [];

  while (hashes.length * 32 < size) {
    counter += 1;

    hashes.push(createHash('sha256').update(`random:${counter}`).digest());
  }

  return Buffer.concat(hashes).subarray(0, size);
};
const privateKey = () => randomBytes(32);

// Check a BIP 340 signature of a message of any length
const isValidSignature = ({key, message, signature}) => {
  const is32 = message.length === 32;

  // A signature of a 32 byte message is also checked by libsecp256k1
  const isLibraryValid = !is32 || verifySchnorr(message, key, signature);

  const r = signature.subarray(0, 32);

  const {hash} = taggedHash({
    data: concat([r, key, message]),
    tag: 'BIP0340/challenge',
  });

  // The signature nonce is the point with the even y coordinate
  const nonce = from([2, ...r]);

  const negated = multiplyPoint({
    point: from([2, ...key]),
    scalar: -bufferAsScalar(hash),
  });

  // s·G - e·P is the signature nonce
  const {point} = addPoints({
    points: [
      multiplyPoint({
        point: from(generator, 'hex'),
        scalar: bufferAsScalar(signature.subarray(32)),
      }).point,
      negated.point,
    ],
  });

  return isLibraryValid && !!point && point.equals(nonce);
};

// Sign with random keys, messages and tweaks, as the BIP 327 reference does
test('Random signing sessions make valid signatures', () => {
  for (let i = 0; i < iterations; i++) {
    const privateKeys = [privateKey(), privateKey(), privateKey()];

    const publicKeys = privateKeys.map(k => from(pointFromScalar(k, true)));

    const message = randomBytes(i % 3 ? 32 : i);

    const tweaks = Array.from({length: i % 4}, (_, j) => ({
      is_xonly: !!((i + j) % 2),
      tweak: randomBytes(32),
    }));

    const {point} = aggregateKeys({tweaks, public_keys: publicKeys});

    const aggregateKey = point.subarray(1);

    // The first two signers make nonces in the first round
    const nonces = privateKeys.slice(0, 2).map((key, j) => generateNonce({
      message,
      aggregate_key: aggregateKey,
      extra: from([i, j]),
      private_key: key,
      public_key: publicKeys[j],
      random: randomBytes(32),
    }));

    const others = aggregateNonces({
      public_nonces: nonces.map(n => n.public_nonce),
    });

    // The last signer signs deterministically once it has the other nonces
    const last = deterministicSign({
      message,
      tweaks,
      aggregate_other_nonce: others.aggregate_nonce,
      private_key: privateKeys[2],
      public_keys: publicKeys,
      random: i % 2 ? randomBytes(32) : undefined,
    });

    const publicNonces = [
      ...nonces.map(n => n.public_nonce),
      last.public_nonce,
    ];

    const {aggregate_nonce} = aggregateNonces({public_nonces: publicNonces});

    const session = {
      aggregate_nonce,
      message,
      tweaks,
      public_keys: publicKeys,
    };

    const signatures = nonces.map((nonce, j) => {
      const {partial_signature} = partialSign({
        ...session,
        private_key: privateKeys[j],
        secret_nonce: nonce.secret_nonce,
      });

      // A secret nonce cannot be used again
      throws(() => partialSign({
        ...session,
        private_key: privateKeys[j],
        secret_nonce: nonce.secret_nonce,
      }));

      return partial_signature;
    });

    const partialSignatures = [...signatures, last.partial_signature];

    // Each partial signature is valid for its own signer and no other
    partialSignatures.forEach((signature, j) => {
      const check = signer => isValidPartialSignature({
        ...session,
        partial_signature: signature,
        public_key: publicKeys[signer],
        public_nonce: publicNonces[signer],
      });

      equal(check(j).is_valid, true, 'Partial signature is valid');
      equal(check((j + 1) % 3).is_valid, false, 'Another signer is invalid');

      const otherMessage = isValidPartialSignature({
        ...session,
        message: randomBytes(32),
        partial_signature: signature,
        public_key: publicKeys[j],
        public_nonce: publicNonces[j],
      });

      equal(otherMessage.is_valid, false, 'Another message is invalid');

      return;
    });

    const {signature} = aggregatePartialSignatures({
      ...session,
      partial_signatures: partialSignatures,
    });

    const isValid = isValidSignature({
      message,
      signature,
      key: aggregateKey,
    });

    equal(isValid, true, 'Signature is a valid BIP 340 signature');
  }

  return;
});
