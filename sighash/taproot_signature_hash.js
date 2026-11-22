const {createHash} = require('node:crypto');

const {numberAsCompactInt} = require('@alexbosworth/blockchain');

const {sigHashAnyoneCanPay} = require('./../psbts/constants');
const {sigHashNone} = require('./../psbts/constants');
const {sigHashSingle} = require('./../psbts/constants');
const {tapSigHashOutputTypeMask} = require('./../psbts/constants');
const {tokensAsBuffer} = require('./../transactions');
const {uint32AsBuffer} = require('./../transactions');

const encode = number => numberAsCompactInt({number}).encoded;
const epoch = Buffer.alloc(1);
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keySpendType = Buffer.alloc(1);
const keyVersion = Buffer.alloc(1);
const noCodeSeparator = Buffer.alloc(4, 0xff);
const scriptSpendType = Buffer.from([2]);
const sha256 = data => createHash('sha256').update(data).digest();
const tag = Buffer.from('TapSighash');

/** Calculate the BIP 341 signature hash of a taproot input without an annex

  A script spend signature hash also commits to the leaf that is spent, with
  the BIP 342 key version and no executed code separator.

  {
    hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    [leaf_hash]: <Spent Taproot Leaf Hash Hex String>
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    sighash: <Signature Hash Type Number>
    spent: {
      script: <Spent Output Script Hex String>
      tokens: <Spent Output Tokens Number>
    }
    vin: <Signing Input Index Number>
  }

  @throws
  <ExpectedOutputForInputSigningWithSigHashSingle Error>
  <ExpectedSpentOutputsOfInputsToHashTaprootSignature Error>

  @returns
  {
    hash: <Signature Hash Buffer Object>
  }
*/
module.exports = ({hashes, leaf_hash, parts, sighash, spent, vin}) => {
  const outputType = sighash & tapSigHashOutputTypeMask;

  const isAnyoneCanPay = !!(sighash & sigHashAnyoneCanPay);
  const isNone = outputType === sigHashNone;
  const isScriptSpend = leaf_hash !== undefined;
  const isSingle = outputType === sigHashSingle;

  // Signing for one output needs an output at the input's index
  if (isSingle && !parts.outputs[vin]) {
    throw new Error('ExpectedOutputForInputSigningWithSigHashSingle');
  }

  // A signature for every input commits to the outputs that they spend
  if (!isAnyoneCanPay && (!hashes.amounts || !hashes.scripts)) {
    throw new Error('ExpectedSpentOutputsOfInputsToHashTaprootSignature');
  }

  const elements = [
    epoch,
    Buffer.from([sighash]),
    parts.version,
    parts.locktime,
  ];

  // Other inputs are committed to unless anyone can pay
  if (!isAnyoneCanPay) {
    elements.push(
      hashes.prevouts,
      hashes.amounts,
      hashes.scripts,
      hashes.sequences,
    );
  }

  // All of the outputs are committed to unless signing for none or for one
  if (!isNone && !isSingle) {
    elements.push(hashes.outputs);
  }

  elements.push(isScriptSpend ? scriptSpendType : keySpendType);

  // The signing input is committed to by its index or by its own details
  if (isAnyoneCanPay) {
    const script = hexAsBuffer(spent.script);

    elements.push(
      parts.outpoints[vin],
      tokensAsBuffer({tokens: spent.tokens}),
      encode(script.length),
      script,
      parts.sequences[vin],
    );
  } else {
    elements.push(uint32AsBuffer({number: vin}));
  }

  // Signing for one output commits to the output at the input's index
  if (isSingle) {
    elements.push(sha256(parts.outputs[vin]));
  }

  // A script spend commits to its leaf, the key version and code separator
  if (isScriptSpend) {
    elements.push(hexAsBuffer(leaf_hash), keyVersion, noCodeSeparator);
  }

  // The signature hash is a hash tagged as a BIP 341 signature hash
  const tagHash = sha256(tag);

  return {hash: sha256(Buffer.concat([tagHash, tagHash, ...elements]))};
};
