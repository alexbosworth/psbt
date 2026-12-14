const {createHash} = require('node:crypto');

const {componentsOfTransaction} = require('@alexbosworth/blockchain');
const {numberAsCompactInt} = require('@alexbosworth/blockchain');
const {scriptAsScriptElements} = require('@alexbosworth/blockchain');

const {aggregateKeys} = require('./../musig2');
const {bip32Path} = require('./../bip32');
const {checkInputSighashTypes} = require('./../checks');
const {checkUpdateArguments} = require('./../checks');
const {compressedKeyByteLength} = require('./constants');
const decodePsbt = require('./decode_psbt');
const globalXpubChainCodes = require('./global_xpub_chain_codes');
const {encodeDerivations} = require('./../bip32');
const encodePsbt = require('./encode_psbt');
const {hash160} = require('./../spends');
const {inputSighashType} = require('./../spends');
const {inputSpentOutput} = require('./../spends');
const {isWitnessProgram} = require('./../utxos');
const {legacyTransactionComponents} = require('./../transactions');
const {matchingDerivations} = require('./../spends');
const mergePairs = require('./merge_pairs');
const {mergedKeyOrigins} = require('./../spends');
const {musig2ParticipantFields} = require('./../spends');
const {paidScripts} = require('./../spends');
const {preimageHash} = require('./../spends');
const psbtSections = require('./psbt_sections');
const sighashAsBuffer = require('./sighash_as_buffer');
const {taprootCommitment} = require('./../utxos');
const {taprootInputFields} = require('./../spends');
const {taprootKeyOrigins} = require('./../spends');
const {taprootOutputKey} = require('./../utxos');
const {tokensByteLength} = require('./constants');
const {transactionId} = require('./../transactions');
const types = require('./types');
const {witnessProgram} = require('./../utxos');
const {witnessVersionZero} = require('./../utxos/constants');
const {xOnlyKeyByteLength} = require('./constants');

const {alloc} = Buffer;
const asElements = script => scriptAsScriptElements({script}).elements || [];
const bufferAsHex = buffer => buffer.toString('hex');
const byKey = (a, b) => bufferAsHex(a.type) < bufferAsHex(b.type) ? -1 : 1;
const byPublicKey = (a, b) => a.public_key < b.public_key ? -1 : 1;
const {concat} = Buffer;
const encode = number => numberAsCompactInt({number}).encoded;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const {isBuffer} = Buffer;
const key = (type, data) => concat([from(type, 'hex'), data]);
const lower = hex => hex.toLowerCase();
const preimageTypes = Object.keys(types.preimage_hash_functions);
const scriptOf = hex => hex === undefined ? hex : from(hex, 'hex');
const sha256 = data => createHash('sha256').update(data).digest();

/** Update a PSBT

  Everything already in the PSBT is kept. Supplied values are added, and they
  replace an existing value that has the same key.

  Scripts and derivations are matched to the output that each input spends and
  to each output. Derivations are only added for keys that the scripts check
  signatures with.

  Taproot key origins are added for the internal key of a taproot input or
  output, and for keys that its leaf scripts check signatures with, listing
  those leaves. A derivation key that tweaks to the key of a taproot output
  without a script tree is added as its internal key.

  When the output being spent is known, taproot input fields are only added
  for a taproot output, and an internal key, merkle root and leaf scripts
  must commit to its output key. Leaf scripts must be in the script tree of
  the internal key and merkle root, and give the internal key and merkle root
  of their control blocks when these are not otherwise known.

  A preimage is added to its input keyed by its hash, made with its hash
  function: hash160, hash256, ripemd160 or sha256.

  MuSig2 participants are added to the taproot inputs and outputs that use
  their aggregate key, or a BIP 328 key derived from it with a supplied
  derivation, as BIP 373 describes. Global xpubs of an aggregate key give the
  chain codes to derive with in place of the BIP 328 chain code. An aggregate
  key is also added as the internal key of an output without scripts. MuSig2
  nonces and partial signatures are added to their input.

  A supplied funding transaction is added as the witness UTXO of a witness
  output, and as the full transaction of a legacy or version 0 witness output,
  so that signers can check the amount being spent.

  The sighash type of an input is chosen once every change to the input is
  merged, including additional attributes. An input with a sighash type after
  the changes keeps it, and all of its signatures must use it. Otherwise,
  supplied signatures give the input the sighash type that all of its
  signatures share, or no sighash type when they use different ones. Taproot
  signatures do not set a sighash type.

  {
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
    psbt: <BIP 174 Encoded PSBT String>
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

  @throws
  <Update PSBT Error>

  @returns
  {
    psbt: <Hex Encoded Partially Signed Bitcoin Transaction String>
  }
*/
module.exports = args => {
  if (!args.psbt) {
    throw new Error('ExpectedPsbtToUpdate');
  }

  const hasAttributes = !!(args.additional_attributes || []).length;
  const hasParticipants = !!(args.musig2_participants || []).length;

  // Raw taproot fields are merged last, so MuSig2 participants are found in
  // a second update that sees them, and then the raw fields are set over it
  if (hasAttributes && hasParticipants) {
    const updated = module.exports({...args, musig2_participants: undefined});

    const withParticipants = module.exports({
      bip32_derivations: args.bip32_derivations,
      musig2_participants: args.musig2_participants,
      psbt: updated.psbt,
    });

    return module.exports({
      additional_attributes: args.additional_attributes,
      psbt: withParticipants.psbt,
    });
  }

  const decoded = decodePsbt({psbt: args.psbt});

  const {chain_codes} = globalXpubChainCodes(decoded);
  const derivations = new Map();
  const fundings = new Map();
  const globalAttributes = [];
  const keySpendKeys = new Map();
  const knownFundings = new Map();
  const pairs = [];
  const pushed = new Map();
  const redeems = new Map();
  const sighashes = new Map();
  const taprootDerivations = new Map();
  const taprootInputs = new Map();
  const witnesses = new Map();

  const {sections} = psbtSections({psbt: args.psbt});

  // The existing pairs of each section are the starting point of the update
  const [globalPairs, ...maps] = sections;

  const tx = legacyTransactionComponents({
    transaction: decoded.unsigned_transaction,
  });

  // Arguments are checked before anything is encoded
  checkUpdateArguments({transaction: tx, update: args});

  const inputAttributes = tx.inputs.map(() => []);
  const musig2Fields = tx.inputs.map(() => []);
  const inputPairs = maps.slice(0, tx.inputs.length);
  const outputAttributes = tx.outputs.map(() => []);
  const outputPairs = maps.slice(tx.inputs.length);
  const signatures = tx.inputs.map(() => []);

  // Group the additional attributes by section once
  (args.additional_attributes || []).forEach(({type, value, vin, vout}) => {
    const pair = {type: hexAsBuffer(type), value: hexAsBuffer(value)};

    if (vin !== undefined) {
      return inputAttributes[vin].push(pair);
    }

    if (vout !== undefined) {
      return outputAttributes[vout].push(pair);
    }

    return globalAttributes.push(pair);
  });

  // Existing global pairs are kept, with additional global attributes set
  const {section: globalSection} = mergePairs({
    order: types.order.global,
    pairs: globalAttributes,
    section: globalPairs,
  });

  globalSection.forEach(n => pairs.push(n));

  pairs.push({separator: true});

  // Index derivations by public key and by public key hash, as lowercase hex
  (args.bip32_derivations || []).forEach(n => {
    const publicKey = hexAsBuffer(n.public_key);

    const derivation = {
      fingerprint: n.fingerprint,
      path: n.path,
      public_key: bufferAsHex(publicKey),
    };

    derivations.set(derivation.public_key, derivation);
    derivations.set(bufferAsHex(hash160({data: publicKey})), derivation);

    const isCompressed = publicKey.length === compressedKeyByteLength;
    const isXOnly = publicKey.length === xOnlyKeyByteLength;

    // A taproot key is the x coordinate of a compressed public key
    if (!isCompressed && !isXOnly) {
      return;
    }

    const xOnlyKey = bufferAsHex(isXOnly ? publicKey : publicKey.subarray(1));

    taprootDerivations.set(xOnlyKey, {
      fingerprint: n.fingerprint,
      path: n.path,
      public_key: xOnlyKey,
    });

    return;
  });

  // Index sighashes by spending outpoint
  (args.sighashes || []).forEach(n => {
    return sighashes.set(`${n.id.toLowerCase()}:${n.vout}`, n.sighash);
  });

  // Group signatures by the input that they sign
  (args.signatures || []).forEach(n => signatures[n.vin].push(n));

  // The participants of each MuSig2 aggregate key are aggregated once
  const aggregates = (args.musig2_participants || []).map(participants => {
    const keys = participants.participant_keys.map(lower);

    try {
      const {point} = aggregateKeys({
        public_keys: keys.map(hexAsBuffer),
        tweaks: [],
      });

      return {aggregate_key: bufferAsHex(point), participant_keys: keys};
    } catch (err) {
      throw new Error('ExpectedValidMusig2ParticipantKeysToUpdatePsbt');
    }
  });

  // MuSig2 nonces and partial signatures are keyed by their keys and leaf
  const musig2Key = n => concat([
    hexAsBuffer(n.participant_key),
    hexAsBuffer(n.aggregate_key),
    hexAsBuffer(n.leaf_hash || ''),
  ]);

  // Group MuSig2 public nonces by the input that they are for
  (args.musig2_public_nonces || []).forEach(n => {
    return musig2Fields[n.vin].push({
      type: key(types.input.musig2_pub_nonce, musig2Key(n)),
      value: hexAsBuffer(n.public_nonce),
    });
  });

  // Group MuSig2 partial signatures by the input that they sign
  (args.musig2_partial_signatures || []).forEach(n => {
    return musig2Fields[n.vin].push({
      type: key(types.input.musig2_partial_sig, musig2Key(n)),
      value: hexAsBuffer(n.partial_signature),
    });
  });

  // Index taproot inputs by the input that they are for
  (args.taproot_inputs || []).forEach(n => taprootInputs.set(n.vin, n));

  // Index supplied funding transactions by id, parsing each one only once
  (args.transactions || []).forEach(transaction => {
    let funding;

    try {
      funding = componentsOfTransaction({transaction});
    } catch (err) {
      throw new Error('ExpectedValidTransactionToUpdatePsbt');
    }

    const {id} = transactionId(funding);

    return fundings.set(id, {transaction, outputs: funding.outputs});
  });

  // Index redeem scripts by their hashes
  (args.redeem_scripts || []).forEach(hex => {
    const [push] = asElements(hex);
    const script = hexAsBuffer(hex);

    redeems.set(bufferAsHex(hash160({data: script})), script);

    // A redeem script can also be given as a push of the redeem script
    if (!isBuffer(push)) {
      return;
    }

    return pushed.set(bufferAsHex(hash160({data: push})), push);
  });

  // Index witness scripts by their hashes
  (args.witness_scripts || []).forEach(hex => {
    const script = hexAsBuffer(hex);

    return witnesses.set(bufferAsHex(sha256(script)), script);
  });

  const hasScripts = !!redeems.size || !!witnesses.size;

  const hasTaprootFields = !!taprootInputs.size || !!aggregates.length;

  // Derivations, scripts and taproot fields are matched to spent outputs
  const isMatching = !!derivations.size || hasScripts || hasTaprootFields;

  // Full funding transactions already in the PSBT are parsed once each
  decoded.inputs.forEach((input, vin) => {
    const {id} = tx.inputs[vin];

    // A full funding transaction is used when no other record has the output
    const isUsed = !fundings.has(id) && !input.witness_utxo;

    if (!isMatching || !isUsed || !input.non_witness_utxo) {
      return;
    }

    // Inputs that spend from the same transaction share its parsed outputs
    if (knownFundings.has(id)) {
      return;
    }

    const funding = componentsOfTransaction({
      transaction: input.non_witness_utxo,
    });

    return knownFundings.set(id, funding.outputs);
  });

  // Iterate through transaction inputs to find the values to set
  const updates = tx.inputs.map((input, vin) => {
    const records = decoded.inputs[vin];
    const supplied = fundings.get(input.id);
    const update = {};

    update.partial_sig = signatures[vin];
    update.sighash_type = sighashes.get(`${input.id}:${input.vout}`);

    // Exit early when there is nothing to find for the output being spent
    if (!isMatching && !supplied) {
      return update;
    }

    const spent = inputSpentOutput({
      known: knownFundings.get(input.id),
      supplied: !!supplied ? supplied.outputs : undefined,
      vout: input.vout,
      witness_utxo: records.witness_utxo,
    });

    // Exit early when there is no spent output script, which can be empty
    if (spent.script === undefined) {
      return update;
    }

    const script = hexAsBuffer(spent.script);

    const {output_key} = taprootOutputKey({script: spent.script});

    // Taproot input fields are only for an input that spends a taproot output
    if (!output_key && taprootInputs.has(vin)) {
      throw new Error('ExpectedSpentTaprootOutputForTaprootInput');
    }

    update.output_key = output_key;

    // Scripts are matched only to the output that the input spends
    const {redeem, witness} = paidScripts({
      pushed,
      redeems,
      script,
      witnesses,
      known_redeem: scriptOf(records.redeem_script),
      known_witness: scriptOf(records.witness_script),
    });

    update.redeem_script = redeem;
    update.witness_script = witness;

    // Derivations are for keys that the input scripts check signatures with
    const matching = matchingDerivations({
      derivations,
      scripts: [script, redeem, witness].filter(n => !!n),
    });

    update.bip32_derivations = matching.derivations;

    // Exit early when there is no supplied funding transaction to add
    if (!supplied) {
      return update;
    }

    const isNested = !!redeem && isWitnessProgram({script: redeem});

    // The output is a witness output when its script or redeem script is one
    const isWitness = isWitnessProgram({script}) || isNested;

    const {version} = witnessProgram({script: isNested ? redeem : script});

    if (isWitness) {
      update.witness_utxo = {script_pub: spent.script, tokens: spent.tokens};
    }

    // Signers check the amount of a version 0 witness output by its funding
    if (!isWitness || version === witnessVersionZero) {
      update.non_witness_utxo = supplied.transaction;
    }

    return update;
  });

  const outputKeys = tx.outputs.map(({script}) => taprootOutputKey({script}));

  const isPayingTaproot = !!outputKeys.find(n => !!n.output_key);
  const isSpendingTaproot = !!updates.find(n => !!n.output_key);

  // Derivation keys are tweaked once to find the internal keys of key spends
  if (isPayingTaproot || isSpendingTaproot) {
    taprootDerivations.forEach(({public_key}) => {
      const {output_key} = taprootCommitment({internal_key: public_key});

      // Exit early when the derivation key is not a point on the curve
      if (!output_key) {
        return;
      }

      return keySpendKeys.set(output_key, public_key);
    });

    // An aggregate key can be the internal key of an output without scripts
    aggregates.forEach(({aggregate_key}) => {
      const internalKey = aggregate_key.slice(2);

      const {output_key} = taprootCommitment({internal_key: internalKey});

      return keySpendKeys.set(output_key, internalKey);
    });
  }

  // Encode inputs into key value pairs
  const inputSections = updates.map((update, vin) => {
    const taprootInput = taprootInputs.get(vin) || {};
    const values = [];

    const taproot = taprootInputFields({
      derivations: taprootDerivations,
      input: decoded.inputs[vin],
      key_spend_keys: keySpendKeys,
      output_key: update.output_key,
      supplied: taprootInput,
    });

    // Legacy UTXO being spent by this input
    if (!!update.non_witness_utxo) {
      values.push({
        type: hexAsBuffer(types.input.non_witness_utxo),
        value: hexAsBuffer(update.non_witness_utxo),
      });
    }

    // Witness UTXO being spent by this input
    if (!!update.witness_utxo) {
      const script = hexAsBuffer(update.witness_utxo.script_pub);

      const tokens = alloc(tokensByteLength);

      tokens.writeBigUInt64LE(BigInt(update.witness_utxo.tokens));

      values.push({
        type: hexAsBuffer(types.input.witness_utxo),
        value: concat([tokens, encode(script.length), script]),
      });
    }

    // Partial signatures, each for the exact public key it was made with
    update.partial_sig.forEach(n => {
      return values.push({
        type: key(types.input.partial_sig, hexAsBuffer(n.public_key)),
        value: hexAsBuffer(n.signature),
      });
    });

    // A new taproot key spend signature replaces an existing one
    if (!!taprootInput.key_spend_sig) {
      values.push({
        type: hexAsBuffer(types.input.tap_key_sig),
        value: hexAsBuffer(taprootInput.key_spend_sig),
      });
    }

    const preimages = (args.preimages || []).filter(n => n.vin === vin);

    // A hash preimage is keyed by its hash, made with its hash function
    preimages.forEach(n => {
      const preimage = hexAsBuffer(n.preimage);

      const type = preimageTypes.find(code => {
        return types.preimage_hash_functions[code] === n.hash_function;
      });

      const {hash} = preimageHash({preimage, type});

      return values.push({type: key(type, hash), value: preimage});
    });

    // Script signatures are keyed by their leaf key and the hash of the leaf
    (taprootInput.script_signatures || []).forEach(n => {
      const leafKey = hexAsBuffer(n.public_key + n.leaf_hash);

      return values.push({
        type: key(types.input.tap_script_sig, leafKey),
        value: hexAsBuffer(n.signature),
      });
    });

    // Sighash type supplied for this input
    if (update.sighash_type !== undefined) {
      values.push({
        type: hexAsBuffer(types.input.sighash_type),
        value: sighashAsBuffer({sighash: update.sighash_type}),
      });
    }

    // Redeem script used in the scriptsig of this input, which can be empty
    if (update.redeem_script !== undefined) {
      values.push({
        type: hexAsBuffer(types.input.redeem_script),
        value: update.redeem_script,
      });
    }

    // Witness script used in this input, which can be empty
    if (update.witness_script !== undefined) {
      values.push({
        type: hexAsBuffer(types.input.witness_script),
        value: update.witness_script,
      });
    }

    // Bip 32 derivations for this input, in order of public key
    (update.bip32_derivations || []).toSorted(byPublicKey).forEach(n => {
      const path = bip32Path({path: n.path});

      return values.push({
        type: key(types.input.bip32_derivation, hexAsBuffer(n.public_key)),
        value: concat([hexAsBuffer(n.fingerprint), path]),
      });
    });

    // Internal key of the taproot output that this input spends
    if (!!taproot.internal_key) {
      values.push({
        type: hexAsBuffer(types.input.tap_internal_key),
        value: hexAsBuffer(taproot.internal_key),
      });
    }

    // Merkle root of the script tree of the taproot output being spent
    if (!!taproot.root_hash) {
      values.push({
        type: hexAsBuffer(types.input.tap_merkle_root),
        value: hexAsBuffer(taproot.root_hash),
      });
    }

    // Leaf scripts are keyed by control block, with the leaf version last
    taproot.leaf_scripts.forEach(({control_block, script, version}) => {
      const leafVersion = from([version]);

      return values.push({
        type: key(types.input.tap_leaf_script, hexAsBuffer(control_block)),
        value: concat([hexAsBuffer(script), leafVersion]),
      });
    });

    const input = decoded.inputs[vin];

    const musig2 = musig2ParticipantFields({
      chain_codes,
      aggregates: !!update.output_key ? aggregates : [],
      derivations: taprootDerivations,
      internal_key: taproot.internal_key || input.taproot_internal_key,
      leaves: [...(input.taproot_leaf_scripts || []), ...taproot.leaf_scripts],
      origins: [...(input.bip32_derivations || []), ...taproot.derivations],
      output_key: update.output_key,
    });

    const {derivations: keyOrigins} = mergedKeyOrigins({
      added: musig2.origins,
      existing: input.bip32_derivations || [],
      origins: taproot.derivations,
    });

    const {taproot: inputOrigins} = encodeDerivations({
      bip32_derivations: keyOrigins.toSorted(byPublicKey),
    });

    // Taproot key origins for this input, in order of public key
    inputOrigins.forEach(n => {
      return values.push({
        type: key(types.input.tap_bip32_derivation, hexAsBuffer(n.key)),
        value: hexAsBuffer(n.value),
      });
    });

    const participantPairs = musig2.participants.map(n => ({
      type: key(
        types.input.musig2_participant_pubkeys,
        hexAsBuffer(n.aggregate_key)
      ),
      value: concat(n.participant_keys.map(hexAsBuffer)),
    }));

    // MuSig2 participants, nonces and partial signatures, in order of key
    [...participantPairs, ...musig2Fields[vin]]
      .toSorted(byKey)
      .forEach(pair => values.push(pair));

    // The new values are set over the existing pairs of the input
    const {section} = mergePairs({
      order: types.order.input,
      pairs: values,
      section: inputPairs[vin],
    });

    // Additional attributes are set over all of the other input pairs
    const {section: merged} = mergePairs({
      order: types.order.input,
      pairs: inputAttributes[vin],
      section,
    });

    // Exit early when no signatures are added to set a sighash type with
    if (!update.partial_sig.length) {
      return merged;
    }

    // The sighash type is chosen once every change to the input is merged
    const {sighash_type} = inputSighashType({pairs: merged});

    // Exit early when the input has a sighash type or the signatures differ
    if (sighash_type === undefined) {
      return merged;
    }

    // The input gets the sighash type that all of its signatures share
    const {section: signed} = mergePairs({
      order: types.order.input,
      pairs: [{
        type: hexAsBuffer(types.input.sighash_type),
        value: sighashAsBuffer({sighash: sighash_type}),
      }],
      section: merged,
    });

    return signed;
  });

  // Each input section follows the global section and ends with a separator
  inputSections.forEach(section => {
    section.forEach(n => pairs.push(n));

    return pairs.push({separator: true});
  });

  // Iterate through outputs to update output data
  tx.outputs.forEach((output, vout) => {
    const records = decoded.outputs[vout];
    const script = hexAsBuffer(output.script);
    const values = [];

    // Scripts are matched to the output script
    const {redeem, witness} = paidScripts({
      pushed,
      redeems,
      script,
      witnesses,
      known_redeem: scriptOf(records.redeem_script),
      known_witness: scriptOf(records.witness_script),
    });

    // Redeem script that the output pays to, which can be empty
    if (redeem !== undefined) {
      values.push({
        type: hexAsBuffer(types.output.redeem_script),
        value: redeem,
      });
    }

    // Witness script that the output pays to, which can be empty
    if (witness !== undefined) {
      values.push({
        type: hexAsBuffer(types.output.witness_script),
        value: witness,
      });
    }

    // Derivations are for keys that the output scripts check signatures with
    const {derivations: found} = matchingDerivations({
      derivations,
      scripts: [script, redeem, witness].filter(n => !!n),
    });

    found.toSorted(byPublicKey).forEach(n => {
      const path = bip32Path({path: n.path});

      return values.push({
        type: key(types.output.bip32_derivation, hexAsBuffer(n.public_key)),
        value: concat([hexAsBuffer(n.fingerprint), path]),
      });
    });

    const {output_key} = outputKeys[vout];
    const hasInternalKey = !!records.taproot_internal_key;
    const hasTree = !!records.taproot_script_tree;

    // A taproot output without a script tree commits only to its internal key
    const isKeySpend = !!output_key && !hasInternalKey && !hasTree;

    const foundKey = isKeySpend ? keySpendKeys.get(output_key) : undefined;

    // The internal key of a key spend output is found by its output key
    if (!!foundKey) {
      values.push({
        type: hexAsBuffer(types.output.tap_internal_key),
        value: hexAsBuffer(foundKey),
      });
    }

    // Key origins are for the internal key and the keys that leaves check
    const {derivations: origins} = taprootKeyOrigins({
      derivations: taprootDerivations,
      existing: records.bip32_derivations || [],
      internal_key: records.taproot_internal_key || foundKey,
      leaves: records.taproot_script_tree || [],
    });

    const musig2 = musig2ParticipantFields({
      chain_codes,
      aggregates: !!output_key ? aggregates : [],
      derivations: taprootDerivations,
      internal_key: records.taproot_internal_key || foundKey,
      leaves: records.taproot_script_tree || [],
      origins: [...(records.bip32_derivations || []), ...origins],
      output_key,
    });

    const {derivations: keyOrigins} = mergedKeyOrigins({
      origins,
      added: musig2.origins,
      existing: records.bip32_derivations || [],
    });

    const {taproot: outputOrigins} = encodeDerivations({
      bip32_derivations: keyOrigins.toSorted(byPublicKey),
    });

    // Taproot key origins for this output, in order of public key
    outputOrigins.forEach(n => {
      return values.push({
        type: key(types.output.tap_bip32_derivation, hexAsBuffer(n.key)),
        value: hexAsBuffer(n.value),
      });
    });

    // MuSig2 participants of the aggregate keys that the output uses
    musig2.participants
      .map(n => ({
        type: key(
          types.output.musig2_participant_pubkeys,
          hexAsBuffer(n.aggregate_key)
        ),
        value: concat(n.participant_keys.map(hexAsBuffer)),
      }))
      .toSorted(byKey)
      .forEach(pair => values.push(pair));

    const {section} = mergePairs({
      order: types.order.output,
      pairs: values,
      section: outputPairs[vout],
    });

    // Additional attributes are set over all of the other output pairs
    const {section: outputSection} = mergePairs({
      order: types.order.output,
      pairs: outputAttributes[vout],
      section,
    });

    outputSection.forEach(n => pairs.push(n));

    return pairs.push({separator: true});
  });

  // The updated PSBT must be a valid PSBT
  const {psbt} = encodePsbt({pairs});

  // Signatures must use the sighash type of their input after every change
  inputSections.forEach(section => checkInputSighashTypes({pairs: section}));

  return {psbt};
};
