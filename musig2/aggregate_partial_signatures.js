const {curveOrder} = require('./constants');
const {scalarByteLength} = require('./constants');
const sessionValues = require('./session_values');

const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {concat} = Buffer;
const {from} = Buffer;
const isEven = point => point[0] === 2;
const {isBuffer} = Buffer;
const n = BigInt(`0x${curveOrder}`);
const scalarAsBuffer = scalar => {
  return from(scalar.toString(16).padStart(scalarByteLength * 2, '0'), 'hex');
};

/** Aggregate MuSig2 partial signatures, as BIP 327 PartialSigAgg does

  {
    aggregate_nonce: <Aggregate Nonce Buffer Object>
    message: <Message Buffer Object>
    partial_signatures: [<Partial Signature Buffer Object>]
    public_keys: [<Compressed Public Key Buffer Object>]
    tweaks: [{
      is_xonly: <Tweak Is X Only Bool>
      tweak: <Tweak Buffer Object>
    }]
  }

  @throws
  <ExpectedValidMusig2PartialSignature Error>
  <Session Values Error>

  @returns
  {
    signature: <BIP 340 Signature Buffer Object>
  }
*/
module.exports = args => {
  const {e, point, r, tacc} = sessionValues({
    aggregate_nonce: args.aggregate_nonce,
    message: args.message,
    public_keys: args.public_keys,
    tweaks: args.tweaks,
  });

  // Partial signatures are not checked here, only added together
  const sum = args.partial_signatures.reduce((total, signature, signer) => {
    const isScalar = isBuffer(signature) &&
      signature.length === scalarByteLength;

    // A partial signature is a scalar less than the order of the curve
    if (!isScalar || bufferAsScalar(signature) >= n) {
      const cause = {signer};

      throw new Error('ExpectedValidMusig2PartialSignature', {cause});
    }

    return (total + bufferAsScalar(signature)) % n;
  },
  0n);

  // The key is negated when the tweaked aggregate key has an odd y
  const g = isEven(point) ? 1n : n - 1n;

  // The accumulated tweak is signed for by the signature as a whole
  const s = (sum + ((e * g) % n) * tacc) % n;

  return {signature: concat([r.subarray(1), scalarAsBuffer(s)])};
};
