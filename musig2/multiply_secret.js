const {privateAdd} = require('tiny-secp256k1');

const {curveOrder} = require('./constants');

const {from} = Buffer;
const n = BigInt(`0x${curveOrder}`);
const wipe = bytes => bytes.fill(0);

/** Multiply a secret scalar by a public scalar

  {
    factor: <Public Scalar BigInt>
    secret: <Secret Scalar Buffer Object>
  }

  @throws
  <UnexpectedZeroMusig2SecretProduct Error>

  @returns
  {
    [product]: <Product Scalar Buffer Object>
  }
*/
module.exports = ({factor, secret}) => {
  // Only the public factor is a BigInt, the secret stays in libsecp256k1
  const bits = (((factor % n) + n) % n).toString(2);

  // Exit early when the product is zero
  if (!/1/.test(bits)) {
    return {};
  }

  // Double and add, with steps set by the bits of the public factor only
  const product = [...bits.slice(1)].reduce((sum, bit) => {
    const doubled = privateAdd(sum, sum);

    const added = bit === '1' ? privateAdd(doubled, secret) : doubled;

    // Each running sum is wiped once the next one is made from it
    wipe(sum);

    if (added !== doubled) {
      wipe(doubled);
    }

    // A zero sum only happens with negligible probability
    if (!added) {
      throw new Error('UnexpectedZeroMusig2SecretProduct');
    }

    return added;
  },
  from(secret));

  const result = from(product);

  wipe(product);

  return {product: result};
};
