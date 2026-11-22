const {encodeWitnessStack} = require('./../transactions');
const fragmentSatisfaction = require('./fragment_satisfaction');
const {isValidSchnorrSignature} = require('./../signatures');
const paidLeafScripts = require('./paid_leaf_scripts');
const {taprootSighashType} = require('./../signatures');
const {taprootSignatureHash} = require('./../sighash');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const sizeOf = elements => encodeWitnessStack({elements}).witness.length;

/** Make the smallest witness that spends a taproot output with a leaf script

  Leaf scripts that are the miniscript and_v of keys, k of n keys, timelocks
  and hashlocks, and that commit to the output key, are satisfied with valid
  signatures of their keys, preimages of their hashes, and the sequence and
  lock time of the transaction. The satisfactions of the fragments are in
  reverse order, since the first fragment checks the top of the stack.

  A signature of a key that a leaf script checks has to be valid. When no
  leaf script is satisfied, the error says what the first leaf script with a
  valid signature is missing.

  {
    hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    leaf_scripts: [{
      control_block: <Taproot Control Block Hex String>
      script: <Leaf Script Hex String>
      version: <Leaf Version Number>
    }]
    output_key: <Taproot Output X Only Public Key Hex String>
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    preimages: <Preimages By Hash Function and Hash Hex Map Object>
    signatures: [{
      leaf_hash: <Taproot Leaf Hash Hex String>
      public_key: <Leaf Script X Only Public Key Hex String>
      signature: <Taproot Script Spend Signature Buffer Object>
    }]
    spent: {
      script: <Spent Output Script Hex String>
      tokens: <Spent Output Tokens Number>
    }
    vin: <Input Index Number>
  }

  @throws
  <ExpectedOutputForInputSigningWithSigHashSingle Error>
  <ExpectedLockTimeForTaprootLeafTimelockToFinalizeInput Error>
  <ExpectedMoreTaprootLeafSignaturesToFinalizeInput Error>
  <ExpectedPreimageForTaprootLeafHashlockToFinalizeInput Error>
  <ExpectedSatisfiedTaprootLeafScriptToFinalizeInput Error>
  <ExpectedSequenceForTaprootLeafTimelockToFinalizeInput Error>
  <ExpectedSpentOutputsOfInputsToHashTaprootSignature Error>
  <ExpectedValidTaprootLeafSignatureToFinalizeInput Error>

  @returns
  {
    witness: [<Witness Stack Element Buffer Object>]
  }
*/
module.exports = args => {
  const checked = new Set();
  const signedHashes = new Map();
  const unmet = [];
  const valid = new Map();
  const witnesses = [];

  const {leaf_scripts} = paidLeafScripts({
    leaf_scripts: args.leaf_scripts,
    output_key: args.output_key,
  });

  // Leaf scripts check signatures of their keys for their own leaf hashes
  leaf_scripts.forEach(leaf => {
    return leaf.keys.forEach(key => checked.add(`${key}:${leaf.leaf_hash}`));
  });

  // Signatures that leaf scripts check are checked against their leaf hash
  args.signatures.forEach(n => {
    const id = `${n.public_key}:${n.leaf_hash}`;

    // Exit early when no leaf script checks the signature
    if (!checked.has(id)) {
      return;
    }

    const {hash_type} = taprootSighashType({signature: n.signature});

    const hashId = `${n.leaf_hash}:${hash_type}`;

    // A hash to sign is calculated once for each leaf and sighash type
    if (!signedHashes.has(hashId)) {
      const {hash} = taprootSignatureHash({
        hashes: args.hashes,
        leaf_hash: n.leaf_hash,
        parts: args.parts,
        sighash: hash_type,
        spent: args.spent,
        vin: args.vin,
      });

      signedHashes.set(hashId, hash);
    }

    const isValid = isValidSchnorrSignature({
      hash: signedHashes.get(hashId),
      public_key: hexAsBuffer(n.public_key),
      signature: n.signature,
    });

    // A signature of a key that a leaf script checks has to be valid
    if (!isValid) {
      throw new Error('ExpectedValidTaprootLeafSignatureToFinalizeInput');
    }

    return valid.set(id, n.signature);
  });

  const locktime = args.parts.locktime.readUInt32LE();
  const sequence = args.parts.sequences[args.vin].readUInt32LE();
  const version = args.parts.version.readUInt32LE();

  leaf_scripts.forEach(leaf => {
    const satisfactions = leaf.fragments.map(fragment => {
      return fragmentSatisfaction({
        fragment,
        locktime,
        sequence,
        version,
        leaf_hash: leaf.leaf_hash,
        preimages: args.preimages,
        signatures: valid,
      });
    });

    const unsatisfied = satisfactions.find(n => !!n.unmet);

    const isSigned = !!leaf.keys.find(key => {
      return valid.has(`${key}:${leaf.leaf_hash}`);
    });

    // A leaf script that was signed says what it is missing
    if (!!unsatisfied && isSigned) {
      unmet.push(unsatisfied.unmet);
    }

    // Exit early when a fragment of the leaf script is not satisfied
    if (!!unsatisfied) {
      return;
    }

    // The last fragment is checked last, so its elements go in first
    const stack = satisfactions.toReversed().flatMap(n => n.elements);

    const controlBlock = hexAsBuffer(leaf.control_block);

    // The leaf script and its control block follow the satisfying elements
    return witnesses.push([...stack, hexAsBuffer(leaf.script), controlBlock]);
  });

  // The smallest witness is used, or the first one of the smallest witnesses
  const [witness] = witnesses.toSorted((a, b) => sizeOf(a) - sizeOf(b));
  const [missing] = unmet;

  // Exit early with what a signed leaf script is missing, when one is signed
  if (!witness && !!missing) {
    throw new Error(missing);
  }

  if (!witness) {
    throw new Error('ExpectedSatisfiedTaprootLeafScriptToFinalizeInput');
  }

  return {witness};
};
