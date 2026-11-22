const {checkInputSighashTypes} = require('./../checks');
const {encodeWitnessStack} = require('./../transactions');
const finalScripts = require('./final_scripts');
const {inputSignatureHash} = require('./../sighash');
const inputSpend = require('./input_spend');
const {isP2shScript} = require('./../utxos');
const isValidFinalSpend = require('./is_valid_final_spend');
const {isValidSchnorrSignature} = require('./../signatures');
const {isValidSignature} = require('./../signatures');
const {keyCodeByteLength} = require('./../psbts/constants');
const leafScriptWitness = require('./leaf_script_witness');
const mergePairs = require('./../psbts/merge_pairs');
const paidKeySignatures = require('./paid_key_signatures');
const {parseWitnessElements} = require('./../transactions');
const {readCompactSize} = require('./../transactions');
const {sigHashAnyoneCanPay} = require('./../psbts/constants');
const {sigHashSingle} = require('./../psbts/constants');
const {tapSigHashOutputTypeMask} = require('./../psbts/constants');
const {taprootOutputKey} = require('./../utxos');
const {taprootSighashType} = require('./../signatures');
const {taprootSignatureHash} = require('./../sighash');
const types = require('./../psbts/types');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const emptyWitness = Buffer.alloc(1);
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const hexOf = n => n === undefined ? n : n.toString('hex');
const maxPushByteLength = 520;
const typeOf = pair => pair.type.subarray(0, 1).toString('hex');
const unknownOutputs = 'ExpectedSpentOutputsOfInputsToHashTaprootSignature';
const xOnlyKeyEnd = keyCodeByteLength + xOnlyKeyByteLength;

/** Finalize the key-value pairs of a PSBT input

  Signatures of the keys that the spending script pays to are checked against
  the signature hash of the input, and only valid signatures are used. A P2SH
  redeem script can be at most 520 bytes, the most that a scriptSig can push.

  A taproot output without a valid key spend signature is spent with the
  smallest witness of a leaf script that its script signatures and preimages
  satisfy. A key spend signature that signs every input is not used when the
  outputs of the other inputs are not known to check it.

  {
    hashes: {
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    pairs: [{
      type: <Key Buffer Object>
      value: <Value Buffer Object>
    }]
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    spent: {
      [script]: <Spent Output Script Hex String>
      [tokens]: <Spent Output Tokens Number>
    }
    taproot_hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    vin: <Input Index Number>
  }

  @throws
  <ExpectedAdditionalSignatures Error>
  <ExpectedOutputForInputSigningWithSigHashSingle Error>
  <ExpectedLockTimeForTaprootLeafTimelockToFinalizeInput Error>
  <ExpectedMoreTaprootLeafSignaturesToFinalizeInput Error>
  <ExpectedPreimageForTaprootLeafHashlockToFinalizeInput Error>
  <ExpectedRedeemScriptToFinalizeInput Error>
  <ExpectedSatisfiedTaprootLeafScriptToFinalizeInput Error>
  <ExpectedSequenceForTaprootLeafTimelockToFinalizeInput Error>
  <ExpectedSignatureForPaidPublicKey Error>
  <ExpectedSignaturesForFinalizedTransaction Error>
  <ExpectedSpentOutputToFinalizeInput Error>
  <ExpectedSpentOutputsOfInputsToHashTaprootSignature Error>
  <ExpectedTaprootKeySpendSignatureToFinalizeInput Error>
  <ExpectedValidFinalScriptsToFinalizeInput Error>
  <ExpectedValidSignatureForPaidPublicKey Error>
  <ExpectedValidTaprootKeySpendSignatureToFinalizeInput Error>
  <ExpectedValidTaprootLeafSignatureToFinalizeInput Error>
  <ExpectedWitnessScriptToFinalizeInput Error>
  <UnexpectedOversizedRedeemScriptToFinalizeInput Error>
  <UnexpectedSigHashTypeForInputSignature Error>
  <UnsupportedScriptTypeToFinalize Error>

  @returns
  {
    pairs: [{
      type: <Key Buffer Object>
      value: <Value Buffer Object>
    }]
  }
*/
module.exports = ({hashes, pairs, parts, spent, taproot_hashes, vin}) => {
  const finals = [];
  const leafScripts = [];
  const preimages = new Map();
  const scriptSignatures = [];
  const signatures = [];
  const values = {};

  pairs.forEach(pair => {
    const type = typeOf(pair);

    // Each partial signature is for the public key in its key
    if (type === types.input.partial_sig) {
      return signatures.push({
        public_key: pair.type.subarray(1),
        signature: pair.value,
      });
    }

    // Each leaf script is keyed by its control block, with its version last
    if (type === types.input.tap_leaf_script) {
      return leafScripts.push({
        control_block: hexOf(pair.type.subarray(1)),
        script: hexOf(pair.value.subarray(0, -1)),
        version: pair.value.at(-1),
      });
    }

    const hashFunction = types.preimage_hash_functions[type];

    // Each hash preimage is keyed by the hash of the preimage
    if (!!hashFunction) {
      const hash = hexOf(pair.type.subarray(1));

      return preimages.set(`${hashFunction}:${hash}`, pair.value);
    }

    // Each script signature is for the leaf key and leaf hash in its key
    if (type === types.input.tap_script_sig) {
      return scriptSignatures.push({
        leaf_hash: hexOf(pair.type.subarray(xOnlyKeyEnd)),
        public_key: hexOf(pair.type.subarray(keyCodeByteLength, xOnlyKeyEnd)),
        signature: pair.value,
      });
    }

    return values[type] = pair.value;
  });

  const finalScriptSig = values[types.input.final_scriptsig];
  const finalScriptWitness = values[types.input.final_scriptwitness];

  const hasFinalScriptSig = finalScriptSig !== undefined;
  const hasFinalScriptWitness = finalScriptWitness !== undefined;
  const hasTapKeySig = !!values[types.input.tap_key_sig];
  const hasTapScriptSig = !!scriptSignatures.length;
  const hasSignatures = !!signatures.length || hasTapKeySig || hasTapScriptSig;

  // An input with a final scriptSig or script witness is already final
  const isFinal = hasFinalScriptSig || hasFinalScriptWitness;

  // Make sure that there is a signature when the input is finalized
  if (!isFinal && !hasSignatures) {
    throw new Error('ExpectedSignaturesForFinalizedTransaction');
  }

  // Final scripts of an input that is already final must spend its output
  if (isFinal) {
    const stack = finalScriptWitness || emptyWitness;

    const {bytes} = readCompactSize({encoded: stack});

    // The elements of the witness follow the count of the elements
    const {elements} = parseWitnessElements({encoded: stack.subarray(bytes)});

    const isValid = isValidFinalSpend({
      hashes,
      parts,
      spent,
      taproot_hashes,
      vin,
      script_sig: hexOf(finalScriptSig),
      witness: elements,
    });

    if (!isValid) {
      throw new Error('ExpectedValidFinalScriptsToFinalizeInput');
    }
  }

  // Signatures must use the sighash type of their input when it has one
  if (!isFinal) {
    checkInputSighashTypes({pairs});
  }

  // An input that is not final gets final scripts for the output it spends
  if (!isFinal) {
    // The output being spent decides how the input is finalized
    if (!spent.script) {
      throw new Error('ExpectedSpentOutputToFinalizeInput');
    }

    const outputScript = hexAsBuffer(spent.script);
    const redeemScript = values[types.input.redeem_script];
    const signedHashes = new Map();
    const witnessScript = values[types.input.witness_script];

    const isP2sh = isP2shScript({script: outputScript});

    // A P2SH redeem script is pushed in the scriptSig, which limits pushes
    if (isP2sh && !!redeemScript && redeemScript.length > maxPushByteLength) {
      throw new Error('UnexpectedOversizedRedeemScriptToFinalizeInput');
    }

    // Signatures sign a hash of how the input spends the output
    const spend = inputSpend({
      spent,
      input: {
        redeem_script: hexOf(redeemScript),
        witness_script: hexOf(witnessScript),
      },
    });

    // Only signatures of the keys that the script pays to can satisfy it
    const {signatures: paid} = paidKeySignatures({
      signatures,
      script: spend.script,
    });

    // Each signature is checked against the hash of its sighash type
    const checked = paid.map(n => {
      const sighash = n.signature.at(-1);

      if (!signedHashes.has(sighash)) {
        const {hash} = inputSignatureHash({
          hashes,
          parts,
          sighash,
          vin,
          is_witness: spend.is_witness,
          script: spend.script,
          tokens: spend.tokens,
        });

        signedHashes.set(sighash, hash);
      }

      const isValid = isValidSignature({
        hash: signedHashes.get(sighash),
        public_key: n.public_key,
        signature: n.signature,
      });

      return {...n, is_valid: isValid};
    });

    const keySpendSig = values[types.input.tap_key_sig];
    let tapKeySig;
    let tapLeafWitness;

    const {output_key} = taprootOutputKey({script: spent.script});

    const hasAmounts = !!taproot_hashes.amounts;
    const isKeySpend = !!output_key && !!keySpendSig;

    const hashType = !isKeySpend ? undefined : taprootSighashType({
      signature: keySpendSig,
    }).hash_type;

    const isAnyoneCanPay = !!(hashType & sigHashAnyoneCanPay);
    const isSingle = (hashType & tapSigHashOutputTypeMask) === sigHashSingle;

    // SIGHASH_SINGLE signs the output of the same index, when there is one
    const isMissingOutput = isSingle && !parts.outputs[vin];

    // A key spend that signs a missing output is not a valid signature
    if (isKeySpend && isMissingOutput) {
      tapKeySig = {is_valid: false, signature: keySpendSig};
    }

    const isSignable = isKeySpend && !isMissingOutput;

    // A key spend that signs every input needs every spent output to check
    const isKeySpendUnchecked = isSignable && !isAnyoneCanPay && !hasAmounts;

    // A key spend signature is checked against the key of the taproot output
    if (isSignable && !isKeySpendUnchecked) {
      const {hash} = taprootSignatureHash({
        parts,
        spent,
        vin,
        hashes: taproot_hashes,
        sighash: hashType,
      });

      const isValid = isValidSchnorrSignature({
        hash,
        public_key: hexAsBuffer(output_key),
        signature: keySpendSig,
      });

      tapKeySig = {is_valid: isValid, signature: keySpendSig};
    }

    const hasKeySpend = !!tapKeySig && tapKeySig.is_valid;

    // Without a valid key spend signature, script signatures spend a leaf
    if (!!output_key && !hasKeySpend && hasTapScriptSig) {
      try {
        const {witness} = leafScriptWitness({
          output_key,
          parts,
          preimages,
          spent,
          vin,
          hashes: taproot_hashes,
          leaf_scripts: leafScripts,
          signatures: scriptSignatures,
        });

        tapLeafWitness = witness;
      } catch (err) {
        // A key spend that cannot be checked needs the other spent outputs
        throw isKeySpendUnchecked ? new Error(unknownOutputs) : err;
      }
    }

    // Exit early when a key spend cannot be checked and no leaf can be spent
    if (isKeySpendUnchecked && !tapLeafWitness) {
      throw new Error(unknownOutputs);
    }

    // Exit early when a key spend signs a missing output and no leaf spends
    if (isKeySpend && isMissingOutput && !tapLeafWitness) {
      throw new Error('ExpectedOutputForInputSigningWithSigHashSingle');
    }

    const scripts = finalScripts({
      redeem: redeemScript,
      script: outputScript,
      signatures: checked,
      tap_key_sig: tapKeySig,
      tap_leaf_witness: tapLeafWitness,
      witness: witnessScript,
    });

    if (scripts.script_sig !== undefined) {
      finals.push({
        type: hexAsBuffer(types.input.final_scriptsig),
        value: scripts.script_sig,
      });
    }

    if (!!scripts.witness) {
      const {witness} = encodeWitnessStack({elements: scripts.witness});

      finals.push({
        type: hexAsBuffer(types.input.final_scriptwitness),
        value: witness,
      });
    }
  }

  // Remove the fields used for signing, MuSig2 too, then add final scripts
  const kept = pairs.filter(pair => !types.signing.includes(typeOf(pair)));

  const {section} = mergePairs({
    order: types.order.input,
    pairs: finals,
    section: kept,
  });

  return {pairs: section};
};
