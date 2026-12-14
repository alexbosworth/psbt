const {pointMultiply} = require('tiny-secp256k1');

const {curveOrder} = require('./constants');
const {scalarByteLength} = require('./constants');

const {from} = Buffer;
const n = BigInt(`0x${curveOrder}`);
const scalarAsBuffer = scalar => {
  return from(scalar.toString(16).padStart(scalarByteLength * 2, '0'), 'hex');
};

/** Multiply a point by a scalar, where null is the point at infinity

  {
    point: <Compressed Point Buffer Object or Null For Infinity>
    scalar: <Scalar BigInt>
  }

  @returns
  {
    point: <Product Compressed Point Buffer Object or Null For Infinity>
  }
*/
module.exports = ({point, scalar}) => {
  const factor = ((scalar % n) + n) % n;

  // Infinity times anything, and anything times zero, is infinity
  if (!point || factor === 0n) {
    return {point: null};
  }

  return {point: from(pointMultiply(point, scalarAsBuffer(factor), true))};
};
