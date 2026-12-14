/** Determine if a MuSig2 session already has its aggregate signature

  {
    input: {
      [taproot_key_spend_sig]: <Taproot Key Spend Signature Hex String>
      [taproot_script_signatures]: [{
        leaf_hash: <Taproot Leaf Hash Hex String>
        public_key: <Signing X Only Public Key Hex String>
      }]
    }
    session: {
      [leaf_hash]: <Spent Leaf Hash Hex String>
      public_key: <Signing X Only Public Key Hex String>
    }
  }

  @returns
  <Session Has Its Signature Bool>
*/
module.exports = ({input, session}) => {
  // A key spend session is signed by the key spend signature of the input
  if (session.leaf_hash === undefined) {
    return input.taproot_key_spend_sig !== undefined;
  }

  // A leaf session is signed by the script signature of its key and leaf
  return !!(input.taproot_script_signatures || []).find(n => {
    return n.leaf_hash === session.leaf_hash &&
      n.public_key === session.public_key;
  });
};
