const {isXOnlyPoint} = require('tiny-secp256k1');
const {xOnlyPointAddTweak} = require('tiny-secp256k1');

const taprootTweak = require('./taproot_tweak');

const bytesAsHex = bytes => Buffer.from(bytes).toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');

/** Get the output key that an internal key and a script tree commit to

  The internal key is tweaked with a hash tagged as a taproot tweak of the key
  and the merkle root of its script tree, or of the key alone without a tree.

  {
    internal_key: <Internal X Only Public Key Hex String>
    [merkle_root]: <Script Tree Merkle Root Hash Hex String>
  }

  @returns
  {
    [output_key]: <Taproot Output X Only Public Key Hex String>
    [parity]: <Output Key Y Coordinate Parity Number>
  }
*/
module.exports = ({internal_key, merkle_root}) => {
  const key = hexAsBuffer(internal_key);

  // Exit early when the internal key is not a point on the curve
  if (!isXOnlyPoint(key)) {
    return {};
  }

  const {tweak} = taprootTweak({merkle_root, internal_key: key});

  const {parity, xOnlyPubkey} = xOnlyPointAddTweak(key, tweak);

  return {parity, output_key: bytesAsHex(xOnlyPubkey)};
};
