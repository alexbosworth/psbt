const {p2pkhOutputScript} = require('@alexbosworth/blockchain');
const {scriptAsScriptElements} = require('@alexbosworth/blockchain');

const {isP2shScript} = require('./../utxos');
const {isWitnessProgram} = require('./../utxos');
const {p2pkhHashByteLength} = require('./../utxos/constants');
const {p2wshHashByteLength} = require('./../utxos/constants');
const signedTaprootSpend = require('./signed_taproot_spend');
const stackSignatures = require('./stack_signatures');
const {taprootWitnessVersion} = require('./../utxos/constants');
const {witnessProgram} = require('./../utxos');
const {witnessVersionZero} = require('./../utxos/constants');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const asElements = script => scriptAsScriptElements({script}).elements || [];
const bufferAsHex = buffer => buffer.toString('hex');
const elementsBeforeScript = elements => elements.slice(0, -1);
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const {isBuffer} = Buffer;

/** Find the signatures and scripts of a signed input from the output it spends

  Signatures of a multisig that not every key signed are unmatched, because
  only checking them against the transaction shows which keys made them.

  {
    script: <Input ScriptSig Hex String>
    spent: <Spent Output Script Hex String>
    witness: [<Witness Stack Element Hex String>]
  }

  @throws
  <Error>

  @returns
  {
    [key_spend_sig]: <Taproot Key Spend Signature Hex String>
    [leaf_scripts]: [{
      control_block: <Taproot Control Block Hex String>
      script: <Leaf Script Hex String>
    }]
    [preimages]: [{
      hash: <Hashlock Hash Hex String>
      hash_function: <Hashlock Hash Function Name String>
      preimage: <Preimage Hex String>
    }]
    [redeem_script]: <Redeem Script Hex String>
    [script_signatures]: [{
      leaf_hash: <Taproot Leaf Hash Hex String>
      public_key: <Leaf Script X Only Public Key Hex String>
      signature: <Taproot Script Spend Signature Hex String>
    }]
    signatures: [{
      hash_type: <Signature Hash Type Number>
      public_key: <Public Key Hex String>
      signature: <Signature Hex String>
    }]
    [unmatched_signatures]: [<Multisig Signature Hex String>]
    [witness_script]: <Witness Script Hex String>
  }
*/
module.exports = ({script, spent, witness}) => {
  const elements = asElements(script);
  const output = hexAsBuffer(spent);
  const stack = witness.map(hexAsBuffer);

  const isP2sh = isP2shScript({script: output});

  // A P2SH spend pushes the redeem script last, and it is kept with the input
  const redeem = isP2sh ? elements.at(-1) : undefined;

  if (isP2sh && !isBuffer(redeem)) {
    throw new Error('ExpectedRedeemScriptForScriptHashSpend');
  }

  // A legacy P2SH spend has the elements that satisfy its redeem script first
  if (isP2sh && !isWitnessProgram({script: redeem})) {
    const {signatures, unmatched} = stackSignatures({
      script: bufferAsHex(redeem),
      stack: elementsBeforeScript(elements),
    });

    return {
      signatures,
      redeem_script: bufferAsHex(redeem),
      unmatched_signatures: unmatched,
    };
  }

  // A witness program is the output script or the redeem script nesting it
  const {program, version} = witnessProgram({
    script: isP2sh ? redeem : output,
  });

  // Exit early when a legacy output is satisfied by the scriptSig elements
  if (!program) {
    const {signatures, unmatched} = stackSignatures({
      script: spent,
      stack: elements,
    });

    return {signatures, unmatched_signatures: unmatched};
  }

  const redeemScript = isP2sh ? bufferAsHex(redeem) : undefined;

  const isVersionOne = version === taprootWitnessVersion;

  // A taproot output is spent with a key spend or with a leaf script
  if (!isP2sh && isVersionOne && program.length === xOnlyKeyByteLength) {
    return {...signedTaprootSpend({stack}), signatures: []};
  }

  // Other witness versions are not spent with signatures for public keys
  if (version !== witnessVersionZero) {
    throw new Error('UnsupportedTransactionSpendType');
  }

  // A public key hash program is satisfied like a P2PKH script of the hash
  if (program.length === p2pkhHashByteLength) {
    const {script: keyHashScript} = p2pkhOutputScript({hash: program});

    const {signatures} = stackSignatures({
      stack,
      script: bufferAsHex(keyHashScript),
    });

    return {signatures, redeem_script: redeemScript};
  }

  // A script hash program is spent with its witness script as the last element
  if (program.length !== p2wshHashByteLength || !stack.length) {
    throw new Error('UnsupportedTransactionSpendType');
  }

  const witnessScript = bufferAsHex(stack.at(-1));

  const {signatures, unmatched} = stackSignatures({
    script: witnessScript,
    stack: elementsBeforeScript(stack),
  });

  return {
    signatures,
    redeem_script: redeemScript,
    unmatched_signatures: unmatched,
    witness_script: witnessScript,
  };
};
