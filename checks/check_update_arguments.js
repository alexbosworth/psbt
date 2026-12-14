const {controlBlockBaseHexLength} = require('./constants');
const {controlBlockMaxHexLength} = require('./constants');
const {controlBlockNodeHexLength} = require('./constants');
const {decodeSignature} = require('./../signatures');
const {fingerprintHexLength} = require('./constants');
const {isBip32Path} = require('./../bip32');
const {maxUint32} = require('./../psbts/constants');
const types = require('./../psbts/types');

const hashFunctions = Object.values(types.preimage_hash_functions);
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const {isArray} = Array;
const isCompressedKey = n => {
  return typeof n === 'string' && /^0[23][0-9a-f]{64}$/i.test(n);
};
const isHash = n => typeof n === 'string' && /^[0-9a-f]{64}$/i.test(n);
const isHex = n => typeof n === 'string' && /^(?:[0-9a-f]{2})*$/i.test(n);
const isIndex = (n, count) => Number.isInteger(n) && n >= 0 && n < count;
const isNonce = n => typeof n === 'string' && /^[0-9a-f]{132}$/i.test(n);
const isTxId = isHash;
const isUint32 = n => Number.isInteger(n) && n >= 0 && n <= maxUint32;
const isXOnlyKey = isHash;
const lower = hex => hex === undefined ? '' : hex.toLowerCase();

// A control block is a base and then up to 128 hashes of its path
const isControlBlockLength = n => {
  if (n < controlBlockBaseHexLength || n > controlBlockMaxHexLength) {
    return false;
  }

  return !((n - controlBlockBaseHexLength) % controlBlockNodeHexLength);
};

/** Check the arguments of a PSBT update before anything is encoded

  {
    transaction: {
      inputs: [{
        id: <Spent Transaction Id Hex String>
        vout: <Spent Output Index Number>
      }]
      outputs: [{
        script: <Output Script Hex String>
        tokens: <Output Tokens Number>
      }]
    }
    update: {
      [additional_attributes]: [{
        type: <Type Hex String>
        value: <Value Hex String>
        [vin]: <Input Index Number>
        [vout]: <Output Index Number>
      }]
      [bip32_derivations]: [{
        fingerprint: <BIP 32 Fingerprint of Parent's Key Hex String>
        [path]: <BIP 32 Derivation Path String>
        public_key: <Public Key Hex String>
      }]
      [musig2_partial_signatures]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        partial_signature: <Partial Signature Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
        vin: <Input Index Number>
      }]
      [musig2_participants]: [{
        participant_keys: [<Participant Compressed Public Key Hex String>]
      }]
      [musig2_public_nonces]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
        public_nonce: <Public Nonce Hex String>
        vin: <Input Index Number>
      }]
      [preimages]: [{
        hash_function: <Hash Function Name String>
        preimage: <Preimage Hex String>
        vin: <Input Index Number>
      }]
      [redeem_scripts]: [<Hex Encoded Redeem Script String>]
      [sighashes]: [{
        id: <Transaction Id String>
        sighash: <Sighash Flag Number>
        vout: <Spending Output Index Number>
      }]
      [signatures]: [{
        [hash_type]: <Signature Hash Type Number>
        public_key: <Public Key Hex String>
        signature: <Signature Hex String>
        vin: <Signature Input Index Number>
      }]
      [taproot_inputs]: [{
        [internal_key]: <Taproot Internal X Only Public Key Hex String>
        [key_spend_sig]: <Taproot Key Spend Signature Hex String>
        [leaf_scripts]: [{
          control_block: <Taproot Control Block Hex String>
          script: <Taproot Leaf Script Hex String>
        }]
        [root_hash]: <Taproot Merkle Root Hash Hex String>
        [script_signatures]: [{
          leaf_hash: <Taproot Leaf Hash Hex String>
          public_key: <Leaf Script X Only Public Key Hex String>
          signature: <Taproot Script Spend Signature Hex String>
        }]
        vin: <Input Index Number>
      }]
      [transactions]: [<Hex Encoded Transaction String>]
      [witness_scripts]: [<Witness Script Hex String>]
    }
  }

  @throws
  <Error>
*/
module.exports = ({transaction, update}) => {
  const derivationKeys = new Set();
  const musig2Nonces = new Set();
  const musig2Signatures = new Set();
  const inputsCount = transaction.inputs.length;
  const outputsCount = transaction.outputs.length;
  const sighashOutpoints = new Set();
  const signatureKeys = new Set();
  const taprootInputs = new Set();
  const spent = new Set(transaction.inputs.map(n => `${n.id}:${n.vout}`));

  const lists = [
    update.additional_attributes,
    update.bip32_derivations,
    update.musig2_partial_signatures,
    update.musig2_participants,
    update.musig2_public_nonces,
    update.preimages,
    update.redeem_scripts,
    update.sighashes,
    update.signatures,
    update.taproot_inputs,
    update.transactions,
    update.witness_scripts,
  ];

  // Lists of values are arrays when they are given
  lists.forEach(list => {
    if (list !== undefined && !isArray(list)) {
      throw new Error('ExpectedArrayOfValuesToUpdatePsbt');
    }

    return;
  });

  (update.additional_attributes || []).forEach(attribute => {
    if (!isHex(attribute.type) || !isHex(attribute.value)) {
      throw new Error('ExpectedHexKeyAndValueForAdditionalAttribute');
    }

    const hasInput = attribute.vin !== undefined;
    const hasOutput = attribute.vout !== undefined;

    // An attribute goes in the global section, an input, or an output
    if (hasInput && hasOutput) {
      throw new Error('ExpectedInputOrOutputIndexForAdditionalAttribute');
    }

    if (hasInput && !isIndex(attribute.vin, inputsCount)) {
      throw new Error('ExpectedInputIndexForAdditionalAttribute');
    }

    if (hasOutput && !isIndex(attribute.vout, outputsCount)) {
      throw new Error('ExpectedOutputIndexForAdditionalAttribute');
    }

    const isGlobal = !hasInput && !hasOutput;

    // The unsigned transaction of a PSBT cannot be changed by an update
    if (isGlobal && attribute.type === types.global.unsigned_tx) {
      throw new Error('UnexpectedUnsignedTransactionAttributeToUpdatePsbt');
    }

    return;
  });

  (update.bip32_derivations || []).forEach(derivation => {
    const {fingerprint} = derivation;

    if (!isHex(fingerprint) || fingerprint.length !== fingerprintHexLength) {
      throw new Error('ExpectedFingerprintForBip32Derivation');
    }

    // A derivation without a path is of the master key itself
    if (derivation.path !== undefined && !isBip32Path(derivation)) {
      throw new Error('ExpectedValidPathForBip32Derivation');
    }

    if (!isHex(derivation.public_key)) {
      throw new Error('ExpectedHexPublicKeyForBip32Derivation');
    }

    const publicKey = derivation.public_key.toLowerCase();

    // A public key can only have one derivation in an update
    if (derivationKeys.has(publicKey)) {
      throw new Error('UnexpectedDuplicateBip32DerivationToUpdatePsbt');
    }

    derivationKeys.add(publicKey);

    return;
  });

  (update.musig2_participants || []).forEach(participants => {
    const keys = participants.participant_keys;

    if (!isArray(keys) || !keys.length) {
      throw new Error('ExpectedParticipantKeysForMusig2Participants');
    }

    if (!keys.every(isCompressedKey)) {
      throw new Error('ExpectedCompressedKeysForMusig2Participants');
    }

    // PSBT fields are keyed by participant, so a key cannot sign twice
    if (new Set(keys.map(n => n.toLowerCase())).size !== keys.length) {
      throw new Error('UnsupportedRepeatedMusig2ParticipantKey');
    }

    return;
  });

  // A MuSig2 field is keyed by its input, aggregate, participant and leaf
  const musig2FieldId = n => [
    n.vin,
    lower(n.aggregate_key),
    lower(n.participant_key),
    lower(n.leaf_hash),
  ].join(':');

  // MuSig2 nonces and partial signatures have the same keys
  const checkMusig2Keys = n => {
    if (!isIndex(n.vin, inputsCount)) {
      throw new Error('ExpectedInputIndexForMusig2FieldToUpdatePsbt');
    }

    if (!isCompressedKey(n.aggregate_key)) {
      throw new Error('ExpectedAggregateKeyForMusig2FieldToUpdatePsbt');
    }

    if (!isCompressedKey(n.participant_key)) {
      throw new Error('ExpectedParticipantKeyForMusig2FieldToUpdatePsbt');
    }

    if (n.leaf_hash !== undefined && !isHash(n.leaf_hash)) {
      throw new Error('ExpectedLeafHashForMusig2FieldToUpdatePsbt');
    }

    return;
  };

  (update.musig2_public_nonces || []).forEach(n => {
    checkMusig2Keys(n);

    if (!isNonce(n.public_nonce)) {
      throw new Error('ExpectedPublicNonceForMusig2PublicNonce');
    }

    // A participant gives one nonce for an aggregate key and leaf
    if (musig2Nonces.has(musig2FieldId(n))) {
      throw new Error('UnexpectedDuplicateMusig2PublicNonceToUpdatePsbt');
    }

    musig2Nonces.add(musig2FieldId(n));

    return;
  });

  (update.musig2_partial_signatures || []).forEach(n => {
    checkMusig2Keys(n);

    if (!isHash(n.partial_signature)) {
      throw new Error('ExpectedPartialSignatureForMusig2PartialSignature');
    }

    // A participant gives one partial signature for an aggregate key and leaf
    if (musig2Signatures.has(musig2FieldId(n))) {
      throw new Error('UnexpectedDuplicateMusig2PartialSignatureToUpdatePsbt');
    }

    musig2Signatures.add(musig2FieldId(n));

    return;
  });

  (update.redeem_scripts || []).forEach(script => {
    if (!isHex(script)) {
      throw new Error('ExpectedHexRedeemScriptToUpdatePsbt');
    }

    return;
  });

  (update.sighashes || []).forEach(sighash => {
    if (!isTxId(sighash.id) || !isUint32(sighash.vout)) {
      throw new Error('ExpectedOutpointForSigHashToUpdatePsbt');
    }

    if (!isUint32(sighash.sighash)) {
      throw new Error('ExpectedUnsignedIntegerSigHashToUpdatePsbt');
    }

    const outpoint = `${sighash.id.toLowerCase()}:${sighash.vout}`;

    // The sighash must be for an outpoint that an input spends
    if (!spent.has(outpoint)) {
      throw new Error('ExpectedSpentOutpointForSigHashToUpdatePsbt');
    }

    // An outpoint can only have one sighash in an update
    if (sighashOutpoints.has(outpoint)) {
      throw new Error('UnexpectedDuplicateSigHashToUpdatePsbt');
    }

    sighashOutpoints.add(outpoint);

    return;
  });

  (update.signatures || []).forEach(signature => {
    if (!isIndex(signature.vin, inputsCount)) {
      throw new Error('ExpectedInputIndexForSignatureToUpdatePsbt');
    }

    if (!isHex(signature.public_key)) {
      throw new Error('ExpectedHexPublicKeyForSignatureToUpdatePsbt');
    }

    if (!isHex(signature.signature)) {
      throw new Error('ExpectedHexSignatureToUpdatePsbt');
    }

    const publicKey = signature.public_key.toLowerCase();

    // A public key can only have one signature for an input in an update
    if (signatureKeys.has(`${signature.vin}:${publicKey}`)) {
      throw new Error('UnexpectedDuplicateSignatureToUpdatePsbt');
    }

    signatureKeys.add(`${signature.vin}:${publicKey}`);

    let decoded;

    // The signature ends with the sighash type that it signed with
    try {
      decoded = decodeSignature({signature: hexAsBuffer(signature.signature)});
    } catch (err) {
      throw new Error('ExpectedValidSignatureToUpdatePsbt');
    }

    // A stated sighash type must be the type that the signature has
    if (signature.hash_type === undefined) {
      return;
    }

    if (!isUint32(signature.hash_type)) {
      throw new Error('ExpectedUnsignedIntegerHashTypeForSignature');
    }

    if (signature.hash_type !== decoded.hash_type) {
      throw new Error('UnexpectedHashTypeForSignatureToUpdatePsbt');
    }

    return;
  });

  (update.preimages || []).forEach(n => {
    if (!isIndex(n.vin, inputsCount)) {
      throw new Error('ExpectedInputIndexForPreimageToUpdatePsbt');
    }

    if (!hashFunctions.includes(n.hash_function)) {
      throw new Error('ExpectedKnownHashFunctionForPreimageToUpdatePsbt');
    }

    if (!isHex(n.preimage)) {
      throw new Error('ExpectedHexPreimageToUpdatePsbt');
    }

    return;
  });

  (update.taproot_inputs || []).forEach(input => {
    if (!isIndex(input.vin, inputsCount)) {
      throw new Error('ExpectedInputIndexForTaprootInputToUpdatePsbt');
    }

    // An input can only have one taproot input in an update
    if (taprootInputs.has(input.vin)) {
      throw new Error('UnexpectedDuplicateTaprootInputToUpdatePsbt');
    }

    taprootInputs.add(input.vin);

    if (input.key_spend_sig !== undefined && !isHex(input.key_spend_sig)) {
      throw new Error('ExpectedHexKeySpendSignatureForTaprootInput');
    }

    if (input.internal_key !== undefined && !isXOnlyKey(input.internal_key)) {
      throw new Error('ExpectedXOnlyInternalKeyForTaprootInput');
    }

    if (input.root_hash !== undefined && !isHash(input.root_hash)) {
      throw new Error('ExpectedRootHashForTaprootInput');
    }

    const leafScripts = input.leaf_scripts;
    const scriptSignatures = input.script_signatures;

    if (leafScripts !== undefined && !isArray(leafScripts)) {
      throw new Error('ExpectedArrayOfLeafScriptsForTaprootInput');
    }

    if (scriptSignatures !== undefined && !isArray(scriptSignatures)) {
      throw new Error('ExpectedArrayOfScriptSignaturesForTaprootInput');
    }

    const controlBlocks = new Set();
    const signedLeaves = new Set();

    (leafScripts || []).forEach(leaf => {
      const controlBlock = leaf.control_block;

      if (!isHex(controlBlock) || !isControlBlockLength(controlBlock.length)) {
        throw new Error('ExpectedControlBlockForTaprootLeafScript');
      }

      if (!isHex(leaf.script)) {
        throw new Error('ExpectedHexScriptForTaprootLeafScript');
      }

      const leafKey = controlBlock.toLowerCase();

      // A leaf script can only be given once for an input
      if (controlBlocks.has(leafKey)) {
        throw new Error('ExpectedUniqueTaprootLeafScriptsToUpdatePsbt');
      }

      controlBlocks.add(leafKey);

      return;
    });

    (scriptSignatures || []).forEach(signature => {
      if (!isHash(signature.leaf_hash)) {
        throw new Error('ExpectedLeafHashForTaprootScriptSignature');
      }

      if (!isXOnlyKey(signature.public_key)) {
        throw new Error('ExpectedXOnlyPublicKeyForTaprootScriptSignature');
      }

      if (!isHex(signature.signature)) {
        throw new Error('ExpectedHexSignatureForTaprootScriptSignature');
      }

      const leafHash = signature.leaf_hash.toLowerCase();
      const publicKey = signature.public_key.toLowerCase();

      // A key can only have one signature for a leaf in an update
      if (signedLeaves.has(`${publicKey}:${leafHash}`)) {
        throw new Error('ExpectedUniqueScriptSignaturesToUpdatePsbt');
      }

      signedLeaves.add(`${publicKey}:${leafHash}`);

      return;
    });

    return;
  });

  (update.transactions || []).forEach(transaction => {
    if (!isHex(transaction)) {
      throw new Error('ExpectedHexTransactionToUpdatePsbt');
    }

    return;
  });

  (update.witness_scripts || []).forEach(script => {
    if (!isHex(script)) {
      throw new Error('ExpectedHexWitnessScriptToUpdatePsbt');
    }

    return;
  });

  return;
};
