const types = require('./types');

const bufferAsHex = buffer => buffer.toString('hex');
const chainCodeEnd = 45;
const chainCodeStart = 13;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const keyEnd = 78;

/** Find the chain codes of the global extended public keys of a PSBT

  BIP 373 uses the chain code of a global xpub of an aggregate key in place
  of the BIP 328 chain code.

  {
    [unrecognized_attributes]: [{
      type: <Global Key Type Hex String>
    }]
  }

  @returns
  {
    chain_codes: <Chain Codes Hex By Compressed Public Key Hex Map Object>
  }
*/
module.exports = args => {
  const chainCodes = new Map();

  (args.unrecognized_attributes || []).forEach(({type}) => {
    const key = hexAsBuffer(type);

    // A global xpub is keyed by its type and then the serialized xpub
    const xpub = key.subarray(1);

    if (bufferAsHex(key.subarray(0, 1)) !== types.global.xpub) {
      return;
    }

    const publicKey = bufferAsHex(xpub.subarray(chainCodeEnd, keyEnd));
    const chainCode = bufferAsHex(xpub.subarray(chainCodeStart, chainCodeEnd));

    // An aggregate key can have global xpubs with different chain codes
    return chainCodes.set(publicKey, [
      ...(chainCodes.get(publicKey) || []),
      chainCode,
    ]);
  });

  return {chain_codes: chainCodes};
};
