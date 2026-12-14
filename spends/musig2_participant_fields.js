const aggregateChildTweaks = require('./aggregate_child_tweaks');
const hash160 = require('./hash160');
const {musig2ChainCode} = require('./../bip32/constants');
const {taprootLeafHash} = require('./../utxos');
const {tapscriptKeys} = require('./../script');

const bufferAsHex = buffer => buffer.toString('hex');
const fingerprintOf = key => bufferAsHex(hash160({data: key}).subarray(0, 4));
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const isXOnly = key => key.length === 64;
const xOnlyOf = key => key.slice(2);

/** Find the MuSig2 aggregate keys of a taproot input or output to add

  {
    aggregates: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
    }]
    [chain_codes]: <Chain Codes Hex By Compressed Public Key Hex Map Object>
    derivations: <Derivations By X Only Public Key Hex Map Object>
    [internal_key]: <Internal X Only Public Key Hex String>
    leaves: [{
      script: <Leaf Script Hex String>
      version: <Leaf Version Number>
    }]
    origins: [{
      fingerprint: <Key Origin Fingerprint Hex String>
      [path]: <BIP 32 Derivation Path String>
      public_key: <Public Key Hex String>
    }]
    [output_key]: <Taproot Output X Only Public Key Hex String>
  }

  @returns
  {
    origins: [{
      fingerprint: <Public Key Fingerprint Hex String>
      leaf_hashes: [<Taproot Leaf Hash Hex String>]
      [path]: <BIP 32 Derivation Path String>
      public_key: <X Only Public Key Hex String>
    }]
    participants: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
    }]
  }
*/
module.exports = args => {
  const origins = new Map();

  // BIP 328 is used unless global xpubs give the aggregate key's chain codes
  const chainCodesOf = key => {
    return (args.chain_codes || new Map()).get(key) || [musig2ChainCode];
  };
  const participants = [];

  // The keys that each leaf checks, found once for every aggregate key
  const leaves = args.leaves.map(({script, version}) => ({
    hash: taprootLeafHash({script, version}).hash,
    keys: tapscriptKeys({script}).keys.map(bufferAsHex),
  }));

  // Taproot key origins with a path can be derived from an aggregate key,
  // whether they are in the PSBT already or are given with the update
  const known = [...args.origins, ...args.derivations.values()];

  const derivable = known.filter(n => {
    return isXOnly(n.public_key) && n.path !== undefined;
  });

  args.aggregates.forEach(aggregate => {
    const aggregateKey = hexAsBuffer(aggregate.aggregate_key);
    const fingerprint = fingerprintOf(aggregateKey);

    // Keys derived from the aggregate key are found by their key origins
    const derived = derivable
      .filter(n => n.fingerprint.toLowerCase() === fingerprint)
      .filter(origin => {
        return !!aggregateChildTweaks({
          aggregate_key: aggregateKey,
          chain_codes: chainCodesOf(aggregate.aggregate_key),
          path: origin.path,
          public_key: origin.public_key,
        }).tweaks;
      })
      .map(n => n.public_key);

    const keys = [xOnlyOf(aggregate.aggregate_key), ...derived];

    // A derived key is used when it is the output key, internal key or a key
    // that a leaf checks, and other derived keys are for other outputs
    const isUsed = key => {
      const isLeafKey = !!leaves.find(n => n.keys.includes(key));

      return key === args.output_key || key === args.internal_key || isLeafKey;
    };

    // The aggregate key spends by key when it is the output or internal key
    const isKeySpend = !!keys.find(key => {
      return key === args.output_key || key === args.internal_key;
    });

    const leafHashes = leaves
      .filter(leaf => !!leaf.keys.find(key => keys.includes(key)))
      .map(leaf => leaf.hash);

    // Exit early when the aggregate key is not used by the output
    if (!isKeySpend && !leafHashes.length) {
      return;
    }

    participants.push(aggregate);

    // Participant keys sign for every leaf of the aggregate key, while a key
    // derived from it is in the leaves that check that derived key
    const signers = [
      ...aggregate.participant_keys.map(n => ({key: xOnlyOf(n), leafHashes})),
      ...derived.filter(isUsed).map(key => ({
        key,
        leafHashes: leaves.filter(n => n.keys.includes(key)).map(n => n.hash),
      })),
    ];

    // Keys with a derivation given with the update get a key origin
    signers.forEach(({key, leafHashes}) => {
      const derivation = args.derivations.get(key);

      if (!derivation) {
        return;
      }

      const origin = origins.get(key) || {...derivation, leaf_hashes: []};

      leafHashes.forEach(hash => {
        if (!origin.leaf_hashes.includes(hash)) {
          origin.leaf_hashes.push(hash);
        }

        return;
      });

      return origins.set(key, origin);
    });

    return;
  });

  return {
    origins: [...origins.values()].map(n => {
      return {...n, leaf_hashes: n.leaf_hashes.toSorted()};
    }),
    participants,
  };
};
