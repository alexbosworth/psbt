const {sign} = require('tiny-secp256k1');

const {alloc} = Buffer;
const entropyByteLength = 32;
const {from} = Buffer;
const highBit = 0x80;

/** Sign a hash with an ECDSA signature that has a low R value

  As Bitcoin Core does, the hash is signed again with a counter as extra
  entropy until the R value has no high bit, so that the signature encodes
  one byte shorter.

  {
    hash: <Hash Buffer Object>
    private_key: <Private Key Buffer Object>
  }

  @returns
  {
    signature: <Compact R and S Signature Buffer Object>
  }
*/
module.exports = ({hash, private_key}) => {
  const grind = counter => {
    const entropy = alloc(entropyByteLength);

    entropy.writeUInt32LE(counter);

    const extra = !counter ? undefined : entropy;

    // The first signature has no extra entropy, then the counter is added
    const signature = from(sign(hash, private_key, extra));

    // Exit early when the R value has no high bit
    if (signature[0] < highBit) {
      return {signature};
    }

    return grind(counter + 1);
  };

  return grind(0);
};
