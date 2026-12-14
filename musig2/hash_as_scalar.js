const {isPrivate} = require('tiny-secp256k1');

const {curveOrder} = require('./constants');
const {scalarByteLength} = require('./constants');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {from} = Buffer;
const n = BigInt(`0x${curveOrder}`);
const scalarAsBuffer = scalar => {
  return from(scalar.toString(16).padStart(scalarByteLength * 2, '0'), 'hex');
};

/** Reduce a secret hash to a scalar modulo the order of the curve

  {
    hash: <Secret Hash Buffer Object>
  }

  @returns
  {
    [scalar]: <Nonzero Scalar Buffer Object>
  }
*/
module.exports = ({hash}) => {
  // A hash that is a valid scalar is used as it is, without BigInt math
  if (isPrivate(hash)) {
    return {scalar: hash};
  }

  // A hash of zero or over the order only happens with negligible probability
  const reduced = bufferAsScalar(hash) % n;

  return {scalar: !reduced ? undefined : scalarAsBuffer(reduced)};
};
