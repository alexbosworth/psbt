const {createHash} = require('node:crypto');

const {numberAsCompactInt} = require('@alexbosworth/blockchain');

const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const encode = number => numberAsCompactInt({number}).encoded;
const {from} = Buffer;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const sha256 = data => createHash('sha256').update(data).digest();
const tag = Buffer.from('TapLeaf');

/** Get the tagged hash of a taproot leaf, of its version and its script

  {
    script: <Leaf Script Hex String>
    version: <Leaf Version Number>
  }

  @returns
  {
    hash: <Taproot Leaf Hash Hex String>
  }
*/
module.exports = ({script, version}) => {
  const leafScript = hexAsBuffer(script);
  const tagHash = sha256(tag);

  const leaf = concat([
    tagHash,
    tagHash,
    from([version]),
    encode(leafScript.length),
    leafScript,
  ]);

  return {hash: bufferAsHex(sha256(leaf))};
};
