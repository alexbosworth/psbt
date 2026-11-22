const {componentsOfTransaction} = require('@alexbosworth/blockchain');

const encodeUnsignedPsbt = require('./encode_unsigned_psbt');
const extractTransaction = require('./extract_transaction');
const finalizePsbt = require('./finalize_psbt');
const {matchedMultisigSignatures} = require('./../spends');
const {signedSpend} = require('./../spends');
const {transactionId} = require('./../transactions');
const {transactionParts} = require('./../sighash');
const updatePsbt = require('./update_psbt');
const {witnessSharedHashes} = require('./../sighash');

const anyFeeRate = Infinity;

/** Convert a signed transaction to a signed PSBT

  Inputs can spend P2PKH, P2WPKH, and nested P2WPKH outputs, and P2SH, P2WSH,
  nested P2WSH, and bare outputs with a script that pays to a public key, to
  a public key hash, or to a multisig. Taproot inputs can be key spends, or
  spends of a leaf script that is a miniscript of keys, k of n keys,
  timelocks and hashlocks joined with and_v. Other spends are rejected, as is
  a conversion that would not finalize to the same transaction.

  The PSBT keeps the exact locktime and input sequences of the transaction.

  {
    spending: [<Spending Transaction Hex String>]
    transaction: <Hex Encoded Transaction String>
  }

  @throws
  <Error>

  @returns
  {
    psbt: <Signed PSBT String>
  }
*/
module.exports = ({spending, transaction}) => {
  const fundings = new Map();
  const preimages = [];
  const redeemScripts = [];
  const signatures = [];
  const taprootInputs = [];
  const tx = componentsOfTransaction({transaction});
  const witnessScripts = [];

  // The signed parts of the transaction are serialized once for all inputs
  const parts = transactionParts({transaction: tx});

  // The hashes that witness signature hashes share are calculated once
  const hashes = witnessSharedHashes({parts});

  // Index the spending transactions by id, parsing each one only once
  spending.forEach(hex => {
    const funding = componentsOfTransaction({transaction: hex});

    const {id} = transactionId(funding);

    return fundings.set(id, funding.outputs);
  });

  // The unsigned transaction keeps the exact sequences and lock time
  const {psbt} = encodeUnsignedPsbt({
    inputs: tx.inputs.map(({id, sequence, vout}) => ({id, sequence, vout})),
    locktime: tx.locktime,
    outputs: tx.outputs,
    version: tx.version,
  });

  // Each input has its own scripts and signatures, found from its spent output
  tx.inputs.forEach((input, vin) => {
    const outputs = fundings.get(input.id);

    if (!outputs || !outputs[input.vout]) {
      throw new Error('ExpectedSpentOutputToConvertTransactionToPsbt');
    }

    const spent = outputs[input.vout];

    const spend = signedSpend({
      script: input.script,
      spent: spent.script,
      witness: input.witness || [],
    });

    if (spend.redeem_script !== undefined) {
      redeemScripts.push(spend.redeem_script);
    }

    if (spend.witness_script !== undefined) {
      witnessScripts.push(spend.witness_script);
    }

    spend.signatures.forEach(n => signatures.push({...n, vin}));

    // Multisig signatures are matched to their keys by checking them
    if (!!spend.unmatched_signatures) {
      const multisig = spend.witness_script || spend.redeem_script;

      const matched = matchedMultisigSignatures({
        hashes,
        parts,
        vin,
        is_witness: spend.witness_script !== undefined,
        script: multisig || spent.script,
        signatures: spend.unmatched_signatures,
        tokens: spent.tokens,
      });

      matched.signatures.forEach(n => signatures.push({...n, vin}));
    }

    const {key_spend_sig, leaf_scripts, script_signatures} = spend;

    // A hashlock preimage is added to the input that it spends with
    (spend.preimages || []).forEach(n => {
      return preimages.push({
        vin,
        hash_function: n.hash_function,
        preimage: n.preimage,
      });
    });

    // Exit early when the input is not a taproot input
    if (!key_spend_sig && !leaf_scripts) {
      return;
    }

    // A taproot input has a key spend signature or leaf script signatures
    return taprootInputs.push({
      key_spend_sig,
      leaf_scripts,
      script_signatures,
      vin,
    });
  });

  const converted = updatePsbt({
    preimages,
    psbt,
    signatures,
    redeem_scripts: redeemScripts,
    taproot_inputs: taprootInputs,
    transactions: spending,
    witness_scripts: witnessScripts,
  });

  // The PSBT must keep everything needed to finalize the same transaction
  const finalized = finalizePsbt({psbt: converted.psbt});

  // The transaction is converted whatever fee rate it pays
  const extracted = extractTransaction({
    max_fee_tokens_per_vbyte: anyFeeRate,
    psbt: finalized.psbt,
  });

  if (extracted.transaction !== transaction.toLowerCase()) {
    throw new Error('ExpectedConvertedPsbtToFinalizeToSameTransaction');
  }

  return {psbt: converted.psbt};
};
