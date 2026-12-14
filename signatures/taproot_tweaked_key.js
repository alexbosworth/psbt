const {pointFromScalar} = require('tiny-secp256k1');
const {privateAdd} = require('tiny-secp256k1');
const {privateNegate} = require('tiny-secp256k1');
const {xOnlyPointFromScalar} = require('tiny-secp256k1');

const taprootTweak = require('./../utxos/taproot_tweak');

const bytesAsHex = bytes => from(bytes).toString('hex');
const {from} = Buffer;
const isOddKey = publicKey => publicKey[0] === 3;

/** Tweak an internal private key to get the private key of its taproot output

  The tweak commits to the internal key and to the merkle root of the output's
  script tree, or to no merkle root when the output has no script tree. An
  internal key with an odd public key is negated before it is tweaked.

  {
    [merkle_root]: <Script Tree Merkle Root Hex String>
    private_key: <Internal Private Key Buffer Object>
  }

  @returns
  {
    output_key: <Taproot Output X Only Public Key Hex String>
    private_key: <Tweaked Private Key Buffer Object>
  }
*/
module.exports = ({merkle_root, private_key}) => {
  const publicKey = pointFromScalar(private_key, true);

  const internalKey = publicKey.subarray(1);

  const {tweak} = taprootTweak({merkle_root, internal_key: internalKey});

  // The internal key is used as the key with the even public key
  const key = isOddKey(publicKey) ? privateNegate(private_key) : private_key;

  const tweaked = privateAdd(key, tweak);

  const tweakedKey = from(tweaked);

  // The negated and tweaked keys made here are wiped once they are copied
  if (key !== private_key) {
    key.fill(0);
  }

  const outputKey = bytesAsHex(xOnlyPointFromScalar(tweaked));

  tweaked.fill(0);

  return {output_key: outputKey, private_key: tweakedKey};
};
