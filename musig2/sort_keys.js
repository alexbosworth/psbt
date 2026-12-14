const {compare} = Buffer;

/** Sort public keys for MuSig2 key aggregation, as BIP 327 KeySort does

  {
    public_keys: [<Compressed Public Key Buffer Object>]
  }

  @returns
  {
    sorted: [<Compressed Public Key Buffer Object>]
  }
*/
module.exports = ({public_keys}) => {
  return {sorted: public_keys.toSorted((a, b) => compare(a, b))};
};
