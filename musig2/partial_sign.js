const {isPrivate} = require('tiny-secp256k1');
const {pointFromScalar} = require('tiny-secp256k1');
const {privateAdd} = require('tiny-secp256k1');
const {privateNegate} = require('tiny-secp256k1');

const {curveOrder} = require('./constants');
const isValidPartialSignature = require('./is_valid_partial_signature');
const keyAggCoefficient = require('./key_agg_coefficient');
const multiplySecret = require('./multiply_secret');
const {scalarByteLength} = require('./constants');
const {secretNonceByteLength} = require('./constants');
const sessionValues = require('./session_values');

const {alloc} = Buffer;
const {concat} = Buffer;
const {from} = Buffer;
const isEven = point => point[0] === 2;
const {isBuffer} = Buffer;
const n = BigInt(`0x${curveOrder}`);
const size = scalarByteLength;
const wipe = bytes => !!bytes && bytes.fill(0);

// Sign with the session values, adding each secret made to the made list
const signWith = ({args, b, e, gacc, k1Secret, k2Secret, made, point, r}) => {
  const secretNonce = args.secret_nonce;

  if (!isPrivate(k1Secret)) {
    throw new Error('ExpectedValidFirstMusig2SecretNonce');
  }

  if (!isPrivate(k2Secret)) {
    throw new Error('ExpectedValidSecondMusig2SecretNonce');
  }

  // The nonce is negated when the final nonce has an odd y coordinate
  const k1 = isEven(r) ? k1Secret : privateNegate(k1Secret);
  const k2 = isEven(r) ? k2Secret : privateNegate(k2Secret);

  made.push(k1, k2);

  const key = args.private_key;

  if (!isBuffer(key) || !isPrivate(key)) {
    throw new Error('ExpectedValidMusig2PrivateKey');
  }

  const publicKey = from(pointFromScalar(key, true));

  // The secret nonce has to be made for the public key of the signing key
  if (!publicKey.equals(secretNonce.subarray(size * 2))) {
    throw new Error('ExpectedMusig2SecretNonceForSigningKey');
  }

  if (!args.public_keys.find(k => k.equals(publicKey))) {
    throw new Error('ExpectedSignerPublicKeyInMusig2PublicKeys');
  }

  const {coefficient} = keyAggCoefficient({
    public_key: publicKey,
    public_keys: args.public_keys,
  });

  // The key is negated when the tweaked key and the tweaks negate it
  const g = isEven(point) ? 1n : n - 1n;

  const isNegated = (g * gacc) % n !== 1n;

  const d = isNegated ? privateNegate(key) : key;

  if (isNegated) {
    made.push(d);
  }

  const bk2 = multiplySecret({factor: b, secret: k2}).product;
  const ead = multiplySecret({factor: (e * coefficient) % n, secret: d});

  made.push(bk2, ead.product);

  // s = k1 + b·k2 + e·a·d, with secrets only in libsecp256k1 operations
  const sum = [k1, bk2, ead.product].reduce((total, term) => {
    // A zero term adds nothing
    if (!term || !total) {
      return total || term;
    }

    const added = privateAdd(total, term);

    made.push(added);

    // A sum of zero is null, and is encoded as zero bytes
    return added;
  });

  const signature = !sum ? alloc(size) : from(sum);

  const publicNonce = concat([
    pointFromScalar(k1Secret, true),
    pointFromScalar(k2Secret, true),
  ]);

  // The partial signature is checked to guard against faults while signing
  const {is_valid} = isValidPartialSignature({
    aggregate_nonce: args.aggregate_nonce,
    message: args.message,
    partial_signature: signature,
    public_key: publicKey,
    public_keys: args.public_keys,
    public_nonce: publicNonce,
    tweaks: args.tweaks,
  });

  if (!is_valid) {
    throw new Error('UnexpectedInvalidMusig2PartialSignature');
  }

  return {partial_signature: signature};
};

/** Make a MuSig2 partial signature, as BIP 327 Sign does

  {
    aggregate_nonce: <Aggregate Nonce Buffer Object>
    message: <Message Buffer Object>
    private_key: <Private Key Buffer Object>
    public_keys: [<Compressed Public Key Buffer Object>]
    secret_nonce: <Secret Nonce Buffer Object>
    tweaks: [{
      is_xonly: <Tweak Is X Only Bool>
      tweak: <Tweak Buffer Object>
    }]
  }

  @throws
  <ExpectedMusig2SecretNonceForSigningKey Error>
  <ExpectedSignerPublicKeyInMusig2PublicKeys Error>
  <ExpectedValidFirstMusig2SecretNonce Error>
  <ExpectedValidMusig2PrivateKey Error>
  <ExpectedValidMusig2SecretNonce Error>
  <ExpectedValidSecondMusig2SecretNonce Error>
  <UnexpectedInvalidMusig2PartialSignature Error>
  <Session Values Error>

  @returns
  {
    partial_signature: <Partial Signature Buffer Object>
  }
*/
module.exports = args => {
  const secretNonce = args.secret_nonce;

  if (!isBuffer(secretNonce) || secretNonce.length !== secretNonceByteLength) {
    throw new Error('ExpectedValidMusig2SecretNonce');
  }

  const {b, e, gacc, point, r} = sessionValues({
    aggregate_nonce: args.aggregate_nonce,
    message: args.message,
    public_keys: args.public_keys,
    tweaks: args.tweaks,
  });

  // Secret scalars are copied out before the secret nonce is erased
  const k1Secret = from(secretNonce.subarray(0, size));
  const k2Secret = from(secretNonce.subarray(size, size * 2));

  // The secret scalars are erased so that the nonce cannot sign again
  secretNonce.fill(0, 0, size * 2);

  // Every secret made here is wiped at the end, the private key is the
  // caller's and is never wiped here
  const made = [k1Secret, k2Secret];

  try {
    return signWith({b, e, gacc, made, point, r, args, k1Secret, k2Secret});
  } finally {
    made.forEach(wipe);
  }
};
