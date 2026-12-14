const {isPointCompressed} = require('tiny-secp256k1');

const addPoints = require('./add_points');
const {compressedPointByteLength} = require('./constants');
const {curveOrder} = require('./constants');
const {generatorPoint} = require('./constants');
const keyAggCoefficient = require('./key_agg_coefficient');
const multiplyPoint = require('./multiply_point');
const {publicNonceByteLength} = require('./constants');
const {scalarByteLength} = require('./constants');
const sessionValues = require('./session_values');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {from} = Buffer;
const isEven = point => point[0] === 2;
const {isBuffer} = Buffer;
const isSame = (a, b) => (!a && !b) || (!!a && !!b && a.equals(b));
const n = BigInt(`0x${curveOrder}`);
const negate = point => from([isEven(point) ? 3 : 2, ...point.subarray(1)]);
const size = compressedPointByteLength;

/** Check a MuSig2 partial signature, as BIP 327 PartialSigVerifyInternal

  {
    aggregate_nonce: <Aggregate Nonce Buffer Object>
    message: <Message Buffer Object>
    partial_signature: <Partial Signature Buffer Object>
    public_key: <Signer Compressed Public Key Buffer Object>
    public_keys: [<Compressed Public Key Buffer Object>]
    public_nonce: <Signer Public Nonce Buffer Object>
    tweaks: [{
      is_xonly: <Tweak Is X Only Bool>
      tweak: <Tweak Buffer Object>
    }]
  }

  @throws
  <ExpectedSignerPublicKeyInMusig2PublicKeys Error>
  <ExpectedValidMusig2PartialSignature Error>
  <ExpectedValidMusig2PublicNonce Error>
  <ExpectedValidMusig2SignerPublicKey Error>
  <Session Values Error>

  @returns
  {
    is_valid: <Partial Signature Is Valid Bool>
  }
*/
module.exports = args => {
  const signature = args.partial_signature;

  if (!isBuffer(signature) || signature.length !== scalarByteLength) {
    throw new Error('ExpectedValidMusig2PartialSignature');
  }

  const {b, e, gacc, point, r} = sessionValues({
    aggregate_nonce: args.aggregate_nonce,
    message: args.message,
    public_keys: args.public_keys,
    tweaks: args.tweaks,
  });

  const s = bufferAsScalar(signature);

  // A partial signature is a scalar less than the order of the curve
  if (s >= n) {
    return {is_valid: false};
  }

  const nonce = args.public_nonce;

  if (!isBuffer(nonce) || nonce.length !== publicNonceByteLength) {
    throw new Error('ExpectedValidMusig2PublicNonce');
  }

  const [r1, r2] = [nonce.subarray(0, size), nonce.subarray(size)];

  if (!isPointCompressed(r1) || !isPointCompressed(r2)) {
    throw new Error('ExpectedValidMusig2PublicNonce');
  }

  const {point: nonceSum} = addPoints({
    points: [r1, multiplyPoint({point: r2, scalar: b}).point],
  });

  // The signer's nonce is negated when the final nonce has an odd y
  const effectiveNonce = isEven(r) || !nonceSum ? nonceSum : negate(nonceSum);

  const key = args.public_key;

  if (!isBuffer(key) || key.length !== size || !isPointCompressed(key)) {
    throw new Error('ExpectedValidMusig2SignerPublicKey');
  }

  if (!args.public_keys.find(k => k.equals(key))) {
    throw new Error('ExpectedSignerPublicKeyInMusig2PublicKeys');
  }

  const {coefficient} = keyAggCoefficient({
    public_key: key,
    public_keys: args.public_keys,
  });

  // The key is negated when the tweaked aggregate key has an odd y
  const g = isEven(point) ? 1n : n - 1n;

  const keyProduct = multiplyPoint({
    point: key,
    scalar: (e * coefficient * ((g * gacc) % n)) % n,
  });

  const expected = addPoints({points: [effectiveNonce, keyProduct.point]});

  const generator = from(generatorPoint, 'hex');

  // s times the generator is the signer's nonce plus e·a·g times its key
  const actual = multiplyPoint({point: generator, scalar: s});

  return {is_valid: isSame(actual.point, expected.point)};
};
