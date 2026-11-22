const {taprootCommitment} = require('./../utxos');
const taprootKeyOrigins = require('./taproot_key_origins');
const {taprootLeafCommitment} = require('./../utxos');

const lowercase = hex => hex === undefined ? hex : hex.toLowerCase();

/** Get the taproot fields to set on an input

  The internal key and merkle root of supplied leaf scripts come from their
  control blocks when they are not otherwise known. A supplied internal key
  or merkle root has to match the control blocks of leaf scripts that the
  input already has, and fills in its other half when that is not known.
  Without a script tree, the internal key is the derivation key that tweaks
  to the output key.

  A supplied internal key and merkle root must tweak to the key of the output
  being spent, or to a valid key when that output is not known. Supplied leaf
  scripts must be in the script tree of the internal key and merkle root.

  {
    derivations: <Derivations By X Only Public Key Hex Map Object>
    input: {
      [bip32_derivations]: [{
        [leaf_hashes]: [<Taproot Leaf Hash Hex String>]
        public_key: <Public Key Hex String>
      }]
      [taproot_internal_key]: <Internal X Only Public Key Hex String>
      [taproot_leaf_scripts]: [{
        control_block: <Taproot Control Block Hex String>
        script: <Leaf Script Hex String>
        version: <Leaf Version Number>
      }]
      [taproot_root_hash]: <Script Tree Merkle Root Hash Hex String>
    }
    key_spend_keys: <Internal Keys By Key Spend Output Key Map Object>
    [output_key]: <Spent Taproot Output Key Hex String>
    supplied: {
      [internal_key]: <Internal X Only Public Key Hex String>
      [leaf_scripts]: [{
        control_block: <Taproot Control Block Hex String>
        script: <Leaf Script Hex String>
      }]
      [root_hash]: <Script Tree Merkle Root Hash Hex String>
    }
  }

  @throws
  <ExpectedInternalKeyAndRootOfExistingLeafScripts Error>
  <ExpectedInternalKeyAndRootOfSpentTaprootOutput Error>
  <ExpectedLeafScriptOfSpentTaprootOutput Error>

  @returns
  {
    derivations: [{
      fingerprint: <Public Key Fingerprint Hex String>
      leaf_hashes: [<Taproot Leaf Hash Hex String>]
      [path]: <BIP 32 Derivation Path String>
      public_key: <X Only Public Key Hex String>
    }]
    [internal_key]: <Internal X Only Public Key Hex String>
    leaf_scripts: [{
      control_block: <Taproot Control Block Hex String>
      script: <Leaf Script Hex String>
      version: <Leaf Version Number>
    }]
    [root_hash]: <Script Tree Merkle Root Hash Hex String>
  }
*/
module.exports = args => {
  const existingLeaves = args.input.taproot_leaf_scripts || [];

  // Supplied leaf scripts commit to an internal key and a script tree root
  const added = (args.supplied.leaf_scripts || []).map(leaf => {
    return {...leaf, ...taprootLeafCommitment(leaf)};
  });

  const suppliedKey = lowercase(args.supplied.internal_key);
  const suppliedRoot = lowercase(args.supplied.root_hash);

  const isKeyOrRootSupplied = !!suppliedKey || !!suppliedRoot;

  // A supplied key or root is checked against the leaf scripts already there
  const existing = !isKeyOrRootSupplied ? [] : existingLeaves.map(leaf => {
    return taprootLeafCommitment(leaf);
  });

  const [leaf] = [...added, ...existing];

  const derived = leaf || {};

  const knownKey = suppliedKey || args.input.taproot_internal_key;
  const knownRoot = suppliedRoot || args.input.taproot_root_hash;
  const leafCount = existingLeaves.length + added.length;

  // An output without a script tree commits only to its internal key
  const isKeySpend = !!args.output_key && !knownRoot && !leafCount;

  const outputInternalKey = args.key_spend_keys.get(args.output_key);

  const keySpendKey = isKeySpend ? outputInternalKey : undefined;

  const internalKey = knownKey || derived.internal_key || keySpendKey;
  const rootHash = knownRoot || derived.merkle_root;

  // A supplied internal key and root must tweak to the spent output key
  if (isKeyOrRootSupplied && !!internalKey) {
    const commitment = taprootCommitment({
      internal_key: internalKey,
      merkle_root: rootHash,
    });

    const isOutputKey = commitment.output_key === args.output_key;

    const isSameOutput = !args.output_key || isOutputKey;

    // Without a known output, the internal key still has to be a valid key
    if (!commitment.output_key || !isSameOutput) {
      throw new Error('ExpectedInternalKeyAndRootOfSpentTaprootOutput');
    }
  }

  // Leaf scripts already on the input must agree with a supplied key or root
  existing.forEach(n => {
    const isSameKey = n.internal_key === internalKey;
    const isSameRoot = n.merkle_root === rootHash;

    if (!isSameKey || !isSameRoot) {
      throw new Error('ExpectedInternalKeyAndRootOfExistingLeafScripts');
    }

    return;
  });

  // Supplied leaf scripts must be in the script tree of the internal key
  added.forEach(n => {
    const commitment = taprootCommitment({
      internal_key: n.internal_key,
      merkle_root: n.merkle_root,
    });

    const isSameKey = n.internal_key === internalKey;
    const isOutputKey = commitment.output_key === args.output_key;

    const isSameOutput = !args.output_key || isOutputKey;
    const isSameParity = commitment.parity === n.parity;
    const isSameRoot = n.merkle_root === rootHash;

    // A leaf script must be in the script tree of the output being spent
    if (!isSameKey || !isSameOutput || !isSameParity || !isSameRoot) {
      throw new Error('ExpectedLeafScriptOfSpentTaprootOutput');
    }

    return;
  });

  // Key origins are for the internal key and the keys that leaves check
  const {derivations} = taprootKeyOrigins({
    derivations: args.derivations,
    existing: args.input.bip32_derivations || [],
    internal_key: internalKey,
    leaves: [...existingLeaves, ...added],
  });

  return {
    derivations,
    internal_key: internalKey,
    leaf_scripts: added.map(({control_block, script, version}) => {
      return {control_block, script, version};
    }),
    root_hash: rootHash,
  };
};
