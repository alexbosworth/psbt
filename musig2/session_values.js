const {isPointCompressed} = require('tiny-secp256k1');

const addPoints = require('./add_points');
const {aggregateNonceByteLength} = require('./constants');
const aggregateKeys = require('./aggregate_keys');
const {compressedPointByteLength} = require('./constants');
const {curveOrder} = require('./constants');
const {generatorPoint} = require('./constants');
const multiplyPoint = require('./multiply_point');
const taggedHash = require('./tagged_hash');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {concat} = Buffer;
const {from} = Buffer;
const {isBuffer} = Buffer;
const isZero = buffer => buffer.every(byte => !byte);
const n = BigInt(`0x${curveOrder}`);
const size = compressedPointByteLength;
const xOnlyOf = point => point.subarray(1);

/** Get the values of a MuSig2 signing session, as BIP 327 GetSessionValues

  {
    aggregate_nonce: <Aggregate Nonce Buffer Object>
    message: <Message Buffer Object>
    public_keys: [<Compressed Public Key Buffer Object>]
    tweaks: [{
      is_xonly: <Tweak Is X Only Bool>
      tweak: <Tweak Buffer Object>
    }]
  }

  @throws
  <ExpectedValidMusig2AggregateNonce Error>
  <Aggregate Keys Error>

  @returns
  {
    b: <Nonce Coefficient BigInt>
    e: <Signature Challenge BigInt>
    gacc: <Accumulated Sign of the Key BigInt>
    point: <Tweaked Aggregate Compressed Public Key Buffer Object>
    r: <Final Nonce Compressed Point Buffer Object>
    tacc: <Accumulated Tweak BigInt>
  }
*/
module.exports = ({aggregate_nonce, message, public_keys, tweaks}) => {
  const {gacc, point, tacc} = aggregateKeys({public_keys, tweaks});

  const nonce = aggregate_nonce;

  if (!isBuffer(nonce) || nonce.length !== aggregateNonceByteLength) {
    throw new Error('ExpectedValidMusig2AggregateNonce');
  }

  const {hash} = taggedHash({
    data: concat([nonce, xOnlyOf(point), message]),
    tag: 'MuSig/noncecoef',
  });

  const b = bufferAsScalar(hash) % n;

  // Each half of the aggregate nonce is a point or zero bytes for infinity
  const [r1, r2] = [nonce.subarray(0, size), nonce.subarray(size)].map(r => {
    if (isZero(r)) {
      return null;
    }

    if (!isPointCompressed(r)) {
      throw new Error('ExpectedValidMusig2AggregateNonce');
    }

    return r;
  });

  const sum = addPoints({
    points: [r1, multiplyPoint({point: r2, scalar: b}).point],
  });

  // A final nonce of infinity is replaced with the generator point
  const r = sum.point || from(generatorPoint, 'hex');

  const challenge = taggedHash({
    data: concat([xOnlyOf(r), xOnlyOf(point), message]),
    tag: 'BIP0340/challenge',
  });

  return {
    b,
    gacc,
    point,
    r,
    tacc,
    e: bufferAsScalar(challenge.hash) % n,
  };
};
