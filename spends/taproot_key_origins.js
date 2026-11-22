const {taprootLeafHash} = require('./../utxos');
const {tapscriptKeys} = require('./../script');

const bufferAsHex = buffer => buffer.toString('hex');

/** Collect taproot key origins of an internal key and of leaf script keys

  A key origin lists the hashes of the leaves whose scripts check signatures
  with its key, along with the leaf hashes that its existing origin lists.
  The internal key signs key spends, so it has an origin even without leaves.

  {
    derivations: <Derivations By X Only Public Key Hex Map Object>
    existing: [{
      [leaf_hashes]: [<Taproot Leaf Hash Hex String>]
      public_key: <Public Key Hex String>
    }]
    [internal_key]: <Internal X Only Public Key Hex String>
    leaves: [{
      script: <Leaf Script Hex String>
      version: <Leaf Version Number>
    }]
  }

  @returns
  {
    derivations: [{
      fingerprint: <Public Key Fingerprint Hex String>
      leaf_hashes: [<Taproot Leaf Hash Hex String>]
      [path]: <BIP 32 Derivation Path String>
      public_key: <X Only Public Key Hex String>
    }]
  }
*/
module.exports = ({derivations, existing, internal_key, leaves}) => {
  const found = new Map();

  // A key with a derivation is found along with a leaf that checks it
  const addKey = (key, leafHash) => {
    const derivation = derivations.get(key);

    if (!derivation) {
      return;
    }

    const keyOrigin = found.get(key) || {...derivation, leaf_hashes: []};

    if (!!leafHash && !keyOrigin.leaf_hashes.includes(leafHash)) {
      keyOrigin.leaf_hashes.push(leafHash);
    }

    return found.set(key, keyOrigin);
  };

  // The internal key signs key spends
  if (internal_key !== undefined) {
    addKey(internal_key);
  }

  leaves.forEach(({script, version}) => {
    const {hash} = taprootLeafHash({script, version});
    const {keys} = tapscriptKeys({script});

    return keys.forEach(key => addKey(bufferAsHex(key), hash));
  });

  // Leaves that an existing origin lists for a key are kept
  existing.forEach(n => {
    const leafHashes = n.leaf_hashes || [];

    return leafHashes.forEach(hash => addKey(n.public_key, hash));
  });

  // Leaf hashes are listed in order
  const origins = [...found.values()].map(n => {
    return {...n, leaf_hashes: n.leaf_hashes.toSorted()};
  });

  return {derivations: origins};
};
