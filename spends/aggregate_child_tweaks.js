const {derivePublicKey} = require('./../bip32');

const bufferAsHex = buffer => buffer.toString('hex');
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const xOnlyOf = key => bufferAsHex(key.subarray(1));

/** Find the BIP 32 tweaks that derive a key origin's key from an aggregate key

  Each chain code is tried in turn, since a PSBT can have several global
  xpubs of one aggregate key.

  {
    aggregate_key: <Aggregate Compressed Public Key Buffer Object>
    chain_codes: [<Chain Code Hex String>]
    path: <BIP 32 Derivation Path String>
    public_key: <Derived X Only Public Key Hex String>
  }

  @returns
  {
    [tweaks]: [<Unhardened Derivation Tweak Buffer Object>]
  }
*/
module.exports = args => {
  const tweaks = args.chain_codes.map(chainCode => {
    try {
      const child = derivePublicKey({
        chain_code: hexAsBuffer(chainCode),
        path: args.path,
        public_key: args.aggregate_key,
      });

      // The derived key has to be the key of the origin
      if (xOnlyOf(child.public_key) !== args.public_key) {
        return null;
      }

      return child.tweaks;
    } catch (err) {
      // A path that cannot be derived from the aggregate key is ignored
      return null;
    }
  });

  return {tweaks: tweaks.find(n => !!n) || undefined};
};
