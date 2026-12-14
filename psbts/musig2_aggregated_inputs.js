const {defaultTapSigHashType} = require('./../signatures/constants');
const globalXpubChainCodes = require('./global_xpub_chain_codes');
const {legacyTransactionComponents} = require('./../transactions');
const {musig2Signatures} = require('./../spends');
const {musig2Spends} = require('./../spends');
const {signedMusig2Sessions} = require('./../spends');
const {spentOutputs} = require('./../spends');
const {tapSigHashTypes} = require('./constants');
const {taprootOutputKey} = require('./../utxos');
const {taprootSharedHashes} = require('./../sighash');
const {taprootSignatureHash} = require('./../sighash');
const {transactionParts} = require('./../sighash');

const isTaprootSigHash = n => !n || tapSigHashTypes.includes(n);

/** Aggregate the MuSig2 partial signatures of PSBT inputs into signatures

  {
    signed: <Decoded PSBT Object>
  }

  @returns
  {
    aggregated: [{
      [key_spend_sig]: <Taproot Key Spend Signature Hex String>
      script_signatures: [{
        leaf_hash: <Taproot Leaf Hash Hex String>
        public_key: <X Only Public Key Hex String>
        signature: <Signature Hex String>
      }]
      vin: <Input Index Number>
    }]
    errors: [<Error Explaining Why an Input Was Not Aggregated Object>]
  }
*/
module.exports = ({signed}) => {
  const aggregated = [];
  const errors = [];

  const {chain_codes} = globalXpubChainCodes(signed);

  const unsigned = legacyTransactionComponents({
    transaction: signed.unsigned_transaction,
  });

  const signedParts = transactionParts({transaction: unsigned});

  const spends = spentOutputs({
    inputs: signed.inputs,
    transaction: unsigned,
  });

  const signedHashes = taprootSharedHashes({
    parts: signedParts,
    spent: spends.spent,
  });

  // Each input's complete sessions are aggregated into signatures
  signed.inputs.forEach((input, vin) => {
    // Exit early when there are no partial signatures to aggregate
    if (!input.musig2_partial_signatures) {
      return;
    }

    const spent = spends.spent[vin];

    const {output_key} = taprootOutputKey({script: spent.script});

    // Only taproot inputs that are not final have MuSig2 signatures
    if (!output_key || input.final_scriptwitness !== undefined) {
      return;
    }

    const hasSigHash = input.sighash_type !== undefined;

    const sighash = hasSigHash ? input.sighash_type : defaultTapSigHashType;

    // BIP 341 fails a signature with a sighash type it does not define
    if (!isTaprootSigHash(input.sighash_type)) {
      errors[vin] = new Error('UnsupportedSigHashTypeToFinalizeInput');

      return;
    }

    try {
      const {sessions} = signedMusig2Sessions({
        input,
        sessions: musig2Spends({chain_codes, input, output_key}).sessions,
      });

      // Complete sessions are aggregated even when a signature exists, since
      // an existing signature that is invalid is replaced by the aggregate
      const signatures = musig2Signatures({
        input,
        sessions: sessions.map(session => ({
          ...session,
          message: taprootSignatureHash({
            sighash,
            spent,
            vin,
            hashes: signedHashes,
            leaf_hash: session.leaf_hash,
            parts: signedParts,
          }).hash,
        })),
      });

      // A session that cannot be aggregated explains a failure to finalize
      errors[vin] = signatures.err;

      const hasKeySpend = !!signatures.key_spend_sig;

      // Exit early when there are no aggregated signatures for the input
      if (!hasKeySpend && !signatures.script_signatures.length) {
        return;
      }

      return aggregated.push({
        vin,
        key_spend_sig: signatures.key_spend_sig,
        script_signatures: signatures.script_signatures,
      });
    } catch (err) {
      // The input can still be finalized with the signatures it has
      errors[vin] = err;

      return;
    }
  });

  return {aggregated, errors};
};
