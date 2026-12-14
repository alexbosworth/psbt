const {compressedPointByteLength} = require('./constants');
const {curveOrder} = require('./constants');
const taggedHash = require('./tagged_hash');

const {alloc} = Buffer;
const bufferAsScalar = buffer => BigInt(`0x${buffer.toString('hex')}`);
const {concat} = Buffer;
const n = BigInt(`0x${curveOrder}`);

/** Get the MuSig2 key aggregation coefficient of a public key

  {
    public_key: <Compressed Public Key Buffer Object>
    public_keys: [<Compressed Public Key Buffer Object>]
  }

  @returns
  {
    coefficient: <Key Aggregation Coefficient BigInt>
  }
*/
module.exports = ({public_key, public_keys}) => {
  const [first] = public_keys;

  // The second key is the first key that is different from the first key
  const second = public_keys.find(key => !key.equals(first)) ||
    alloc(compressedPointByteLength);

  if (public_key.equals(second)) {
    return {coefficient: 1n};
  }

  const keys = taggedHash({data: concat(public_keys), tag: 'KeyAgg list'});

  const {hash} = taggedHash({
    data: concat([keys.hash, public_key]),
    tag: 'KeyAgg coefficient',
  });

  return {coefficient: bufferAsScalar(hash) % n};
};
