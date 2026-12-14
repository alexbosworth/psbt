const {createHmac} = require('node:crypto');

const {isPointCompressed} = require('tiny-secp256k1');
const {pointAddScalar} = require('tiny-secp256k1');

const {bip32KeyByteLength} = require('./constants');
const {bip32KeyLimit} = require('./constants');
const {bip32PathSeparator} = require('./constants');
const {curveOrder} = require('./constants');
const {decBase} = require('./constants');

const {alloc} = Buffer;
const bufferAsBigInt = buffer => BigInt(`0x${buffer.toString('hex')}`);
const chainCodeByteLength = 32;
const {concat} = Buffer;
const {from} = Buffer;
const hmacSha512 = (key, data) => {
  return createHmac('sha512', key).update(data).digest();
};
const {isBuffer} = Buffer;
const isIndex = n => /^\d+$/.test(n) && Number(n) < bip32KeyLimit;
const masterMarker = 'm';
const n = BigInt(`0x${curveOrder}`);

/** Derive a child public key along an unhardened BIP 32 path

  {
    chain_code: <Chain Code Buffer Object>
    [path]: <Unhardened BIP 32 Derivation Path String>
    public_key: <Compressed Public Key Buffer Object>
  }

  @throws
  <ExpectedChainCodeToDerivePublicKey Error>
  <ExpectedCompressedPublicKeyToDerivePublicKey Error>
  <ExpectedUnhardenedPathToDerivePublicKey Error>
  <UnexpectedInvalidChildPublicKey Error>

  @returns
  {
    chain_code: <Child Chain Code Buffer Object>
    public_key: <Child Compressed Public Key Buffer Object>
    tweaks: [<Plain Tweak of Each Step Buffer Object>]
  }
*/
module.exports = args => {
  const chainCode = args.chain_code;

  if (!isBuffer(chainCode) || chainCode.length !== chainCodeByteLength) {
    throw new Error('ExpectedChainCodeToDerivePublicKey');
  }

  if (!isBuffer(args.public_key) || !isPointCompressed(args.public_key)) {
    throw new Error('ExpectedCompressedPublicKeyToDerivePublicKey');
  }

  // A missing path is the key itself
  const [master, ...steps] = (args.path || masterMarker)
    .split(bip32PathSeparator);

  if (master !== masterMarker) {
    throw new Error('ExpectedUnhardenedPathToDerivePublicKey');
  }

  // A public key only derives unhardened children
  if (!steps.every(isIndex)) {
    throw new Error('ExpectedUnhardenedPathToDerivePublicKey');
  }

  return steps.reduce((parent, step) => {
    const index = alloc(bip32KeyByteLength);

    index.writeUInt32BE(parseInt(step, decBase));

    const data = concat([parent.public_key, index]);

    const hash = hmacSha512(parent.chain_code, data);

    const tweak = hash.subarray(0, chainCodeByteLength);

    // The tweak has to be less than the order of the curve
    if (bufferAsBigInt(tweak) >= n) {
      throw new Error('UnexpectedInvalidChildPublicKey');
    }

    const child = pointAddScalar(parent.public_key, tweak, true);

    // The child key cannot be the point at infinity
    if (!child) {
      throw new Error('UnexpectedInvalidChildPublicKey');
    }

    return {
      chain_code: hash.subarray(chainCodeByteLength),
      public_key: from(child),
      tweaks: [...parent.tweaks, tweak],
    };
  },
  {chain_code: chainCode, public_key: args.public_key, tweaks: []});
};
