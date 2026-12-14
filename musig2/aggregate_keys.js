const {isPointCompressed} = require('tiny-secp256k1');

const addPoints = require('./add_points');
const applyTweak = require('./apply_tweak');
const {compressedPointByteLength} = require('./constants');
const keyAggCoefficient = require('./key_agg_coefficient');
const multiplyPoint = require('./multiply_point');

const {isBuffer} = Buffer;
const isKey = n => isBuffer(n) && n.length === compressedPointByteLength;

/** Aggregate public keys into a MuSig2 aggregate key, then apply tweaks

  {
    public_keys: [<Compressed Public Key Buffer Object>]
    tweaks: [{
      is_xonly: <Tweak Is X Only Bool>
      tweak: <Tweak Buffer Object>
    }]
  }

  @throws
  <ExpectedMusig2PublicKeys Error>
  <ExpectedMusig2TweakLessThanCurveOrder Error>
  <ExpectedMusig2TweakOf32Bytes Error>
  <ExpectedValidMusig2PublicKey Error>
  <UnexpectedInfinityForMusig2AggregateKey Error>
  <UnexpectedInfinityForMusig2TweakedKey Error>

  @returns
  {
    gacc: <Accumulated Sign of the Key BigInt>
    point: <Aggregate Compressed Public Key Buffer Object>
    tacc: <Accumulated Tweak BigInt>
  }
*/
module.exports = ({public_keys, tweaks}) => {
  if (!public_keys.length) {
    throw new Error('ExpectedMusig2PublicKeys');
  }

  // Each signer has to give a valid compressed public key
  public_keys.forEach((key, signer) => {
    if (!isKey(key) || !isPointCompressed(key)) {
      throw new Error('ExpectedValidMusig2PublicKey', {cause: {signer}});
    }

    return;
  });

  // Each key is multiplied by its coefficient and the products are added
  const products = public_keys.map(key => {
    const {coefficient} = keyAggCoefficient({public_keys, public_key: key});

    return multiplyPoint({point: key, scalar: coefficient}).point;
  });

  const {point} = addPoints({points: products});

  // The sum is only infinity with negligible probability
  if (!point) {
    throw new Error('UnexpectedInfinityForMusig2AggregateKey');
  }

  // Tweaks are applied in order, starting with no sign flip and no tweak
  return tweaks.reduce((context, n) => {
    return applyTweak({
      gacc: context.gacc,
      is_xonly: n.is_xonly,
      point: context.point,
      tacc: context.tacc,
      tweak: n.tweak,
    });
  },
  {point, gacc: 1n, tacc: 0n});
};
