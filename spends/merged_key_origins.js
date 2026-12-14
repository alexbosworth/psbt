/** Merge added taproot key origins into key origins

  {
    added: [{
      fingerprint: <Public Key Fingerprint Hex String>
      leaf_hashes: [<Taproot Leaf Hash Hex String>]
      [path]: <BIP 32 Derivation Path String>
      public_key: <X Only Public Key Hex String>
    }]
    existing: [{
      [leaf_hashes]: [<Taproot Leaf Hash Hex String>]
      public_key: <Public Key Hex String>
    }]
    origins: [{
      fingerprint: <Public Key Fingerprint Hex String>
      leaf_hashes: [<Taproot Leaf Hash Hex String>]
      [path]: <BIP 32 Derivation Path String>
      public_key: <X Only Public Key Hex String>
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
module.exports = ({added, existing, origins}) => {
  const merged = new Map(origins.map(n => [n.public_key, n]));

  added.forEach(origin => {
    const current = merged.get(origin.public_key);

    const previous = existing.find(n => n.public_key === origin.public_key);

    // Leaf hashes of the key are combined, keeping existing leaf hashes
    const hashes = new Set([
      ...origin.leaf_hashes,
      ...(!!current ? current.leaf_hashes : []),
      ...(!!previous ? previous.leaf_hashes || [] : []),
    ]);

    return merged.set(origin.public_key, {
      ...(current || origin),
      leaf_hashes: [...hashes].toSorted(),
    });
  });

  return {derivations: [...merged.values()]};
};
