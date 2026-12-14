const {createHash} = require('node:crypto');

const {concat} = Buffer;
const {from} = Buffer;
const sha256 = data => createHash('sha256').update(data).digest();

/** Get a BIP 340 tagged hash of data

  {
    data: <Data Buffer Object>
    tag: <Tag String>
  }

  @returns
  {
    hash: <Tagged Hash Buffer Object>
  }
*/
module.exports = ({data, tag}) => {
  const tagHash = sha256(from(tag));

  // The tag hash is repeated before the data
  return {hash: sha256(concat([tagHash, tagHash, data]))};
};
