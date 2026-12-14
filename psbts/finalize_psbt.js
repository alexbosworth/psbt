const decodePsbt = require('./decode_psbt');
const encodePsbt = require('./encode_psbt');
const {finalizeInputPairs} = require('./../spends');
const {legacyTransactionComponents} = require('./../transactions');
const musig2AggregatedInputs = require('./musig2_aggregated_inputs');
const psbtSections = require('./psbt_sections');
const {spentOutputs} = require('./../spends');
const {taprootSharedHashes} = require('./../sighash');
const {transactionParts} = require('./../sighash');
const types = require('./types');
const {witnessSharedHashes} = require('./../sighash');

const bufferAsHex = buffer => buffer.toString('hex');
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const scriptSigType = types.input.tap_script_sig;

// Add aggregated MuSig2 signatures to the pairs of an input
const withSignatures = ({pairs, signatures}) => {
  // Exit early when there are no aggregated signatures for the input
  if (!signatures) {
    return pairs;
  }

  const keySpend = !signatures.key_spend_sig ? [] : [{
    type: hexAsBuffer(types.input.tap_key_sig),
    value: hexAsBuffer(signatures.key_spend_sig),
  }];

  // A script signature is keyed by its x-only key and then its leaf hash
  const scriptSpends = signatures.script_signatures.map(n => ({
    type: hexAsBuffer(`${scriptSigType}${n.public_key}${n.leaf_hash}`),
    value: hexAsBuffer(n.signature),
  }));

  const added = [...keySpend, ...scriptSpends];

  const addedTypes = added.map(n => bufferAsHex(n.type));

  // An aggregated signature replaces an existing signature of the same key
  const kept = pairs.filter(n => !addedTypes.includes(bufferAsHex(n.type)));

  return [...kept, ...added];
};

/** Finalize the inputs of a PSBT

  Inputs are finalized for the output that they spend, so they need a UTXO.
  The output must pay to a public key, a public key hash, or a multisig,
  directly or through a redeem or witness script, or be a taproot output with
  a key spend signature or a leaf script that can be satisfied.

  Signatures of the keys that a script pays to are checked against the
  transaction and the outputs that they spend, and an invalid signature stops
  its input from being finalized. ECDSA signatures need a low s value. A
  taproot signature that signs every input needs the output that each input
  spends. A key spend signature that cannot be checked without them is not
  used when a leaf script can spend the input instead.

  A taproot output without a valid key spend signature is spent with the
  smallest witness of a leaf script that is a miniscript of keys, k of n
  keys (multi_a), timelocks (older and after) and hashlocks (sha256, hash256,
  ripemd160 and hash160) joined with and_v. The leaf script is satisfied with
  valid signatures, exactly k of them for k of n keys, preimages that the
  PSBT has for its hashlocks, and a sequence and lock time that meet its
  timelocks.

  An input that is already final keeps its final scripts. Its final scripts are
  checked the same way as the final scripts of a transaction being extracted.

  A P2SH redeem script can be at most 520 bytes, the most that a scriptSig
  can push. Witness scripts are not limited this way.

  BIP 373 MuSig2 partial signatures are checked and aggregated into taproot
  signatures once every participant has signed.

  Final inputs keep their UTXO and the fields not used for signing, such as
  unknown and proprietary fields.

  When finalizing is partial, inputs that cannot be finalized, such as inputs
  that are not signed yet, are left as they are instead of stopping the PSBT
  from being finalized.

  {
    [is_partial]: <Finalize Only the Inputs That Can Be Finalized Bool>
    psbt: <BIP 174 Encoded PSBT Hex String>
  }

  @throws
  <Finalize PSBT Error>

  @returns
  {
    psbt: <BIP 174 Encoded PSBT Hex String>
  }
*/
module.exports = ({is_partial, psbt}) => {
  const signed = decodePsbt({psbt});

  const hasPartials = !!signed.inputs.find(n => {
    return !!n.musig2_partial_signatures;
  });

  // MuSig2 partial signatures are aggregated into signatures first
  const musig2 = !hasPartials ? {aggregated: [], errors: []} :
    musig2AggregatedInputs({signed});

  const pairs = [];

  const {sections} = psbtSections({psbt});

  // The pairs of each section are the starting point of the finalized PSBT
  const [globalPairs, ...maps] = sections;

  const transaction = legacyTransactionComponents({
    transaction: signed.unsigned_transaction,
  });

  // The signed parts of the transaction are serialized once for all inputs
  const parts = transactionParts({transaction});

  // The hashes that witness signature hashes share are calculated once
  const hashes = witnessSharedHashes({parts});

  // The outputs that inputs spend, parsing each previous transaction once
  const {spent} = spentOutputs({transaction, inputs: signed.inputs});

  // The hashes that taproot signature hashes share are calculated once
  const taprootHashes = taprootSharedHashes({parts, spent});

  globalPairs.forEach(pair => pairs.push(pair));

  // End of global type values
  pairs.push({separator: true});

  transaction.inputs.forEach((txIn, vin) => {
    let section = maps[vin];

    // Aggregated MuSig2 signatures are only kept in a finalized input
    const signatures = musig2.aggregated.find(n => n.vin === vin);

    // Each input is finalized for the output that it spends
    try {
      const finalized = finalizeInputPairs({
        hashes,
        parts,
        vin,
        pairs: withSignatures({signatures, pairs: maps[vin]}),
        spent: spent[vin],
        taproot_hashes: taprootHashes,
      });

      section = finalized.pairs;
    } catch (err) {
      // Inputs that cannot be finalized are left as they are when partial
      if (!is_partial) {
        throw musig2.errors[vin] || err;
      }
    }

    section.forEach(pair => pairs.push(pair));

    // Input pairs termination
    return pairs.push({separator: true});
  });

  // The output pairs are kept as they are
  maps.slice(transaction.inputs.length).forEach(section => {
    section.forEach(pair => pairs.push(pair));

    // Output pairs termination
    return pairs.push({separator: true});
  });

  // The finalized PSBT must be a valid PSBT
  const encoded = encodePsbt({pairs});

  return {psbt: encoded.psbt};
};
