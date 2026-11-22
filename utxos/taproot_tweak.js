const {createHash} = require('node:crypto');

const {concat} = Buffer;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const noMerkleRoot = Buffer.alloc(0);
const sha256 = data => createHash('sha256').update(data).digest();
const tag = Buffer.from('TapTweak');

/** Get the BIP 341 tweak of an internal key and its script tree merkle root

  {
    internal_key: <Internal X Only Public Key Buffer Object>
    [merkle_root]: <Script Tree Merkle Root Hash Hex String>
  }

  @returns
  {
    tweak: <Taproot Tweak Buffer Object>
  }
*/
module.exports = ({internal_key, merkle_root}) => {
  const hasRoot = merkle_root !== undefined;
  const tagHash = sha256(tag);

  // An output without a script tree commits to the internal key alone
  const root = hasRoot ? hexAsBuffer(merkle_root) : noMerkleRoot;

  // The tweak is a hash tagged as a taproot tweak of the key and the root
  const tweak = sha256(concat([tagHash, tagHash, internal_key, root]));

  return {tweak};
};
