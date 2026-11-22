const {createHash} = require('node:crypto');

const taprootLeafHash = require('./taproot_leaf_hash');
const {taprootLeafVersionMask} = require('./../psbts/constants');

const bufferAsHex = buffer => buffer.toString('hex');
const {compare} = Buffer;
const {concat} = Buffer;
const hashByteLength = 32;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const internalKeyEnd = 33;
const parityMask = 1;
const sha256 = data => createHash('sha256').update(data).digest();
const tag = Buffer.from('TapBranch');

/** Get the internal key and merkle root that a control block commits to

  The control block starts with the leaf version and the parity of the output
  key, then the internal key, then the hashes of the path from the leaf to
  the root of the script tree.

  {
    control_block: <Taproot Control Block Hex String>
    script: <Leaf Script Hex String>
  }

  @returns
  {
    internal_key: <Internal X Only Public Key Hex String>
    leaf_hash: <Taproot Leaf Hash Hex String>
    merkle_root: <Script Tree Merkle Root Hash Hex String>
    parity: <Output Key Y Coordinate Parity Number>
    version: <Leaf Version Number>
  }
*/
module.exports = ({control_block, script}) => {
  const controlBlock = hexAsBuffer(control_block);
  const tagHash = sha256(tag);

  const version = controlBlock[0] & taprootLeafVersionMask;

  const {hash} = taprootLeafHash({script, version});

  const leaf = hexAsBuffer(hash);
  const path = controlBlock.subarray(internalKeyEnd);

  const count = path.length / hashByteLength;

  const siblings = Array.from({length: count}, (_, i) => {
    return path.subarray(i * hashByteLength, (i + 1) * hashByteLength);
  });

  // Each hash in the path joins the node with it, the smaller hash first
  const root = siblings.reduce((node, sibling) => {
    const isNodeFirst = compare(node, sibling) < 0;

    const children = isNodeFirst ? [node, sibling] : [sibling, node];

    return sha256(concat([tagHash, tagHash, ...children]));
  }, leaf);

  return {
    version,
    internal_key: bufferAsHex(controlBlock.subarray(1, internalKeyEnd)),
    leaf_hash: hash,
    merkle_root: bufferAsHex(root),
    parity: controlBlock[0] & parityMask,
  };
};
