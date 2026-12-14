const {isPointCompressed} = require('tiny-secp256k1');

const addPoints = require('./add_points');
const {compressedPointByteLength} = require('./constants');
const {publicNonceByteLength} = require('./constants');

const {alloc} = Buffer;
const {concat} = Buffer;
const {isBuffer} = Buffer;
const size = compressedPointByteLength;

/** Aggregate MuSig2 public nonces, as BIP 327 NonceAgg does

  {
    public_nonces: [<Public Nonce Buffer Object>]
  }

  @throws
  <ExpectedValidMusig2PublicNonce Error>

  @returns
  {
    aggregate_nonce: <Aggregate Nonce Buffer Object>
  }
*/
module.exports = ({public_nonces}) => {
  // Each public nonce is two compressed points, one after the other
  const halves = public_nonces.map((nonce, signer) => {
    if (!isBuffer(nonce) || nonce.length !== publicNonceByteLength) {
      throw new Error('ExpectedValidMusig2PublicNonce', {cause: {signer}});
    }

    const points = [nonce.subarray(0, size), nonce.subarray(size)];

    // Both halves of a public nonce have to be points, not infinity
    if (!points.every(point => isPointCompressed(point))) {
      throw new Error('ExpectedValidMusig2PublicNonce', {cause: {signer}});
    }

    return points;
  });

  const aggregated = [0, 1].map(half => {
    const {point} = addPoints({points: halves.map(n => n[half])});

    // The point at infinity is encoded as zero bytes
    return point || alloc(size);
  });

  return {aggregate_nonce: concat(aggregated)};
};
