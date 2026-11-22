const {p2pkhOutputScript} = require('@alexbosworth/blockchain');

const {isP2shScript} = require('./../utxos');
const {isWitnessProgram} = require('./../utxos');
const {p2pkhHashByteLength} = require('./../utxos/constants');
const {p2wshHashByteLength} = require('./../utxos/constants');
const {pushData} = require('./../script');
const satisfyingStack = require('./satisfying_stack');
const {taprootWitnessVersion} = require('./../utxos/constants');
const {witnessProgram} = require('./../utxos');
const {witnessVersionZero} = require('./../utxos/constants');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const asPushes = items => Buffer.concat(items.map(data => pushData({data})));

/** Make the final scripts that spend an output

  The kind of spend comes from the script of the output that is spent

  {
    [redeem]: <Redeem Script Buffer Object>
    script: <Spent Output Script Buffer Object>
    signatures: [{
      is_valid: <Signature Is Valid Bool>
      public_key: <Public Key Buffer Object>
      signature: <Signature Buffer Object>
    }]
    [tap_key_sig]: {
      is_valid: <Signature Is Valid Bool>
      signature: <Taproot Key Spend Signature Buffer Object>
    }
    [tap_leaf_witness]: [<Leaf Script Spend Witness Element Buffer Object>]
    [witness]: <Witness Script Buffer Object>
  }

  @throws
  <Error>

  @returns
  {
    [script_sig]: <Final ScriptSig Buffer Object>
    [witness]: [<Final Script Witness Stack Element Buffer Object>]
  }
*/
module.exports = args => {
  const isP2sh = isP2shScript({script: args.script});

  // A P2SH output is spent with the redeem script that it pays to
  if (isP2sh && args.redeem === undefined) {
    throw new Error('ExpectedRedeemScriptToFinalizeInput');
  }

  // The script being spent is the redeem script when the output is P2SH
  const spent = isP2sh ? args.redeem : args.script;

  // A script that is not a witness program is satisfied by the scriptSig
  if (!isWitnessProgram({script: spent})) {
    const {stack} = satisfyingStack({
      script: spent,
      signatures: args.signatures,
    });

    // A redeem script is pushed after the elements that satisfy it
    return {script_sig: asPushes(isP2sh ? [...stack, args.redeem] : stack)};
  }

  const {program, version} = witnessProgram({script: spent});

  // A witness program nested in P2SH is pushed alone in the scriptSig
  const scriptSig = isP2sh ? pushData({data: args.redeem}) : undefined;

  const isVersionOne = version === taprootWitnessVersion;

  // A taproot output is spent with its key spend signature or a leaf script
  if (!isP2sh && isVersionOne && program.length === xOnlyKeyByteLength) {
    const hasKeySpend = !!args.tap_key_sig && args.tap_key_sig.is_valid;

    // Without a valid key spend signature, a leaf script spends the output
    if (!hasKeySpend && !!args.tap_leaf_witness) {
      return {witness: args.tap_leaf_witness};
    }

    if (!args.tap_key_sig) {
      throw new Error('ExpectedTaprootKeySpendSignatureToFinalizeInput');
    }

    if (!args.tap_key_sig.is_valid) {
      throw new Error('ExpectedValidTaprootKeySpendSignatureToFinalizeInput');
    }

    return {witness: [args.tap_key_sig.signature]};
  }

  // Other witness versions are not spent with signatures and scripts
  if (version !== witnessVersionZero) {
    throw new Error('UnsupportedScriptTypeToFinalize');
  }

  // A public key hash program is satisfied like a P2PKH script of the hash
  if (program.length === p2pkhHashByteLength) {
    const {script: keyHashScript} = p2pkhOutputScript({hash: program});

    const {stack} = satisfyingStack({
      script: keyHashScript,
      signatures: args.signatures,
    });

    return {script_sig: scriptSig, witness: stack};
  }

  // Version 0 programs are either a public key hash or a script hash
  if (program.length !== p2wshHashByteLength) {
    throw new Error('UnsupportedScriptTypeToFinalize');
  }

  if (args.witness === undefined) {
    throw new Error('ExpectedWitnessScriptToFinalizeInput');
  }

  const {stack} = satisfyingStack({
    script: args.witness,
    signatures: args.signatures,
  });

  // A witness script is the last element, after the elements that satisfy it
  return {script_sig: scriptSig, witness: [...stack, args.witness]};
};
