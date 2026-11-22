const {sizeOfTransaction} = require('@alexbosworth/blockchain');
const {transactionFromComponents} = require('@alexbosworth/blockchain');

const {checkFeeRate} = require('./../checks');
const decodePsbt = require('./decode_psbt');
const {isValidFinalSpend} = require('./../spends');
const {legacyTransactionComponents} = require('./../transactions');
const {parseWitnessElements} = require('./../transactions');
const {signsEveryAmount} = require('./../spends');
const {spentOutputs} = require('./../spends');
const {taprootSharedHashes} = require('./../sighash');
const {transactionParts} = require('./../sighash');
const {witnessSharedHashes} = require('./../sighash');

const bufferAsHex = buffer => buffer.toString('hex');
const emptyScriptSig = '';
const emptyScriptWitness = '';
const hexAsBuffer = hex => Buffer.from(hex, 'hex');

/** Extract a transaction from a finalized PSBT

  Every input needs a final scriptSig or a final script witness, either of
  which can be empty. A transaction needs inputs and outputs to be extracted.

  The transaction is serialized with witnesses when an input has a final
  script witness with at least one element, even if the element is empty.

  Final scripts are checked against the output that their input spends, when it
  is known and it is a kind of output that finalizing supports. Scripts must be
  the scripts that the output pays to, and signatures must be valid signatures
  that nodes relay, with a low s value. Scripts that only push data are run,
  and so are the rules that make a script fail whatever it runs on, such as its
  size, its pushes and disabled opcodes. A scriptSig that always fails is
  rejected even when its spent output is not known. Other final scripts, and
  taproot spends with an annex, are not checked.

  When every input has a UTXO, the fee is checked: outputs cannot spend more
  than the inputs, and the fee rate cannot be over the maximum fee rate,
  which is 25,000 tokens per vbyte unless another maximum is given. A given
  maximum fee rate needs the UTXO of every input to check it.

  A given maximum fee rate also needs the full previous transaction of each
  input, unless a valid final taproot signature signs every input. Other
  signatures, such as version 0 witness signatures and taproot signatures with
  SIGHASH_ANYONECANPAY, only commit to the amount of their own input, so a
  witness UTXO alone could claim less than its input spends. The default
  maximum fee rate only catches gross mistakes, such as a large input without
  its change output, but it trusts the amount of a witness UTXO, so it does not
  protect against a PSBT that misstates an amount. A maximum fee rate of
  Infinity does not limit the fee.

  {
    [max_fee_tokens_per_vbyte]: <Maximum Fee Tokens Per Virtual Byte Number>
    psbt: <BIP 174 Encoded PSBT Hex String>
  }

  @throws
  <Extract Transaction Error>

  @returns
  {
    transaction: <Hex Serialized Transaction String>
  }
*/
module.exports = ({max_fee_tokens_per_vbyte, psbt}) => {
  const decoded = decodePsbt({psbt});

  const tx = legacyTransactionComponents({
    transaction: decoded.unsigned_transaction,
  });

  // A transaction without inputs would be read as a witness transaction
  if (!tx.inputs.length) {
    throw new Error('ExpectedInputsToExtractTransaction');
  }

  // A transaction without outputs can never be valid
  if (!tx.outputs.length) {
    throw new Error('ExpectedOutputsToExtractTransaction');
  }

  // The signed parts of the transaction are serialized once for all inputs
  const parts = transactionParts({transaction: tx});

  // The hashes that witness signature hashes share are calculated once
  const hashes = witnessSharedHashes({parts});

  // The outputs that inputs spend, parsing each previous transaction once
  const {spent} = spentOutputs({inputs: decoded.inputs, transaction: tx});

  // The hashes that taproot signature hashes share are calculated once
  const taprootHashes = taprootSharedHashes({parts, spent});

  // Attach every input's finalized scriptsig and witness to form the inputs
  const inputs = tx.inputs.map((txIn, vin) => {
    const input = decoded.inputs[vin];

    // An empty final script is still a final script
    const hasScriptSig = input.final_scriptsig !== undefined;
    const hasWitness = input.final_scriptwitness !== undefined;

    if (!hasScriptSig && !hasWitness) {
      throw new Error('ExpectedFinalScriptSigsAndWitnesses');
    }

    const scriptWitness = input.final_scriptwitness || emptyScriptWitness;

    // Split the final script witness into elements by their stated lengths
    const {elements} = parseWitnessElements({
      encoded: hexAsBuffer(scriptWitness),
    });

    const isValid = isValidFinalSpend({
      hashes,
      parts,
      vin,
      script_sig: input.final_scriptsig,
      spent: spent[vin],
      taproot_hashes: taprootHashes,
      witness: elements,
    });

    // Final scripts that are known not to spend the output are not extracted
    if (!isValid) {
      throw new Error('ExpectedValidFinalScriptsToExtractTransaction');
    }

    const witness = elements.map(bufferAsHex);

    return {
      witness,
      id: txIn.id,
      script: input.final_scriptsig || emptyScriptSig,
      sequence: txIn.sequence,
      vout: txIn.vout,
    };
  });

  const {transaction} = transactionFromComponents({
    inputs,
    locktime: tx.locktime,
    outputs: tx.outputs,
    version: tx.version,
  });

  const {vsize} = sizeOfTransaction({transaction});

  const hasMaxFeeRate = max_fee_tokens_per_vbyte !== undefined;

  // A taproot signature of every amount proves the amounts that inputs spend
  const isAmountsSigned = hasMaxFeeRate && !!inputs.find((input, vin) => {
    return signsEveryAmount({
      parts,
      vin,
      hashes: taprootHashes,
      spent: spent[vin],
      witness: input.witness.map(hexAsBuffer),
    });
  });

  // The fee is checked when the output that every input spends is known
  checkFeeRate({
    max_fee_tokens_per_vbyte,
    spent,
    vsize,
    inputs: decoded.inputs,
    is_amounts_signed: isAmountsSigned,
    outputs: tx.outputs,
  });

  return {transaction};
};
