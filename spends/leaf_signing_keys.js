const paidLeafScripts = require('./paid_leaf_scripts');

/** Find the signing keys that the leaf scripts of a taproot input check

  Leaf scripts that are a miniscript that can be spent with signatures, and
  that commit to the output key, are signed by each signing key that they
  check. A key that already signed a leaf keeps its existing signature.

  {
    input: {
      [taproot_leaf_scripts]: [{
        control_block: <Taproot Control Block Hex String>
        script: <Leaf Script Hex String>
        version: <Leaf Version Number>
      }]
      [taproot_script_signatures]: [{
        leaf_hash: <Taproot Leaf Hash Hex String>
        public_key: <Leaf Script X Only Public Key Hex String>
      }]
    }
    keys: <Signing Keys By X Only Public Key Hex Map Object>
    output_key: <Taproot Output X Only Public Key Hex String>
  }

  @returns
  {
    keys: [{
      leaf_hash: <Taproot Leaf Hash Hex String>
      private_key: <Private Key Buffer Object>
      public_key: <X Only Public Key Hex String>
    }]
  }
*/
module.exports = ({input, keys, output_key}) => {
  const found = new Map();
  const signed = new Set();

  // Keys that already signed a leaf are not used to sign the leaf again
  (input.taproot_script_signatures || []).forEach(n => {
    return signed.add(`${n.public_key}:${n.leaf_hash}`);
  });

  const {leaf_scripts} = paidLeafScripts({
    output_key,
    leaf_scripts: input.taproot_leaf_scripts || [],
  });

  leaf_scripts.forEach(leaf => {
    return leaf.keys.forEach(publicKey => {
      const id = `${publicKey}:${leaf.leaf_hash}`;
      const key = keys.get(publicKey);

      // Exit early when the key is not a signing key or it signed already
      if (!key || signed.has(id)) {
        return;
      }

      return found.set(id, {
        leaf_hash: leaf.leaf_hash,
        private_key: key.private_key,
        public_key: publicKey,
      });
    });
  });

  return {keys: [...found.values()]};
};
