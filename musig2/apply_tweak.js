const {pointFromScalar} = require('tiny-secp256k1');

const addPoints = require('./add_points');
const {curveOrder} = require('./constants');
const {scalarByteLength} = require('./constants');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {from} = Buffer;
const isEven = point => point[0] === 2;
const {isBuffer} = Buffer;
const n = BigInt(`0x${curveOrder}`);
// The negation of a point with an odd y coordinate has an even y coordinate
const evenOf = point => from([2, ...point.subarray(1)]);

/** Apply a plain or x-only tweak to a MuSig2 aggregate key, as BIP 327 does

  {
    gacc: <Accumulated Sign of the Key BigInt>
    is_xonly: <Tweak Is X Only Bool>
    point: <Aggregate Compressed Public Key Buffer Object>
    tacc: <Accumulated Tweak BigInt>
    tweak: <Tweak Buffer Object>
  }

  @throws
  <ExpectedMusig2TweakLessThanCurveOrder Error>
  <ExpectedMusig2TweakOf32Bytes Error>
  <UnexpectedInfinityForMusig2TweakedKey Error>

  @returns
  {
    gacc: <Accumulated Sign of the Key BigInt>
    point: <Tweaked Compressed Public Key Buffer Object>
    tacc: <Accumulated Tweak BigInt>
  }
*/
module.exports = ({gacc, is_xonly, point, tacc, tweak}) => {
  if (!isBuffer(tweak) || tweak.length !== scalarByteLength) {
    throw new Error('ExpectedMusig2TweakOf32Bytes');
  }

  // An x-only tweak is added to the key with the even y coordinate
  const g = !!is_xonly && !isEven(point) ? n - 1n : 1n;

  const t = bufferAsScalar(tweak);

  if (t >= n) {
    throw new Error('ExpectedMusig2TweakLessThanCurveOrder');
  }

  const signed = g === 1n ? point : evenOf(point);

  // A zero tweak adds the point at infinity
  const tweakPoint = t === 0n ? null : from(pointFromScalar(tweak, true));

  const tweaked = addPoints({points: [signed, tweakPoint]});

  if (!tweaked.point) {
    throw new Error('UnexpectedInfinityForMusig2TweakedKey');
  }

  return {
    gacc: (g * gacc) % n,
    point: tweaked.point,
    tacc: (t + g * tacc) % n,
  };
};
