const {createPsbt} = require('./../../../');
const {decodePsbt} = require('./../../../');
const {encodeSignature} = require('./../../../signatures');
const ref = require('./../../bips/macros/reference');
const {keyOf} = require('./scenario');
const {keyPoolSize} = require('./scenario');
const {otherKeyIndexOf} = require('./scenario');
const {signPsbt} = require('./../../../');
const {updatePsbt} = require('./../../../');

const allSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const bufferAsHex = buffer => buffer.toString('hex');
const fee = 1000;
const {from} = Buffer;
const leafVersion = 0xc0;
const network = 'regtest';
const p2wpkhHash = key => bufferAsHex(ref.hash160(from(key, 'hex')));
const tokens = 100000;
const unspendable = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';
const xOnlyOf = key => key.slice(2);

// Decoded signatures keep their sighash type apart from the signature
const withType = (signature, type) => {
  return !type ? signature : `${signature}${bufferAsHex(from([type]))}`;
};

// A witness UTXO field value for an output script
const witnessUtxo = script => {
  const amount = Buffer.alloc(8);
  const output = from(script, 'hex');

  amount.writeBigUInt64LE(BigInt(tokens));

  return bufferAsHex(Buffer.concat([amount, from([output.length]), output]));
};

// The keys, scripts and taproot details of an input of a scenario
const detailsOf = input => {
  const keys = input.participants.map(keyOf);

  // Single key inputs spend with their one key
  if (!input.kind.startsWith('musig')) {
    const [key] = keys;

    const isTaproot = input.kind === 'single_key';

    const output = ref.taprootOutput({internal_key: xOnlyOf(key.public_key)});

    return {
      keys,
      internal_key: isTaproot ? xOnlyOf(key.public_key) : undefined,
      output_key: isTaproot ? output.output_key : undefined,
      script: isTaproot ? output.script : `0014${p2wpkhHash(key.public_key)}`,
    };
  }

  // MuSig2 participants are sorted, as BIP 390 and LND sort them
  const participantKeys = ref.keySort(keys.map(n => n.public_key));

  const aggregate = bufferAsHex(ref.keyAgg(participantKeys).point);

  // A key that isn't a participant, for leaves with another key
  const otherIndex = otherKeyIndexOf(input);

  const other = xOnlyOf(keyOf(otherIndex).public_key);
  const xAggregate = xOnlyOf(aggregate);

  // A leaf checks the aggregate key, another key, or both of them
  const {internalKey, leaf} = {
    musig_key: {internalKey: xAggregate},
    musig_leaf: {internalKey: unspendable, leaf: `20${xAggregate}ac`},
    musig_multi: {
      internalKey: unspendable,
      leaf: `20${xAggregate}ac20${other}ba529c`,
    },
    musig_root: {internalKey: xAggregate, leaf: `20${other}ac`},
  }[input.kind];

  const leafHash = !leaf ? undefined : ref.tapLeafHash(leaf, leafVersion);

  const output = ref.taprootOutput({
    internal_key: internalKey,
    root: leafHash,
  });

  return {
    aggregate,
    keys,
    other_key: keyOf(otherIndex).public_key,
    participant_keys: participantKeys,
    internal_key: internalKey,
    leaf,
    leaf_hash: leafHash,
    control_block: !leaf ? undefined : bufferAsHex(ref.controlBlock({
      internal_key: internalKey,
      parity: output.parity,
    })),
    output_key: output.output_key,
    script: output.script,
  };
};

// A PSBT of a scenario with no signing yet, knowing the chosen spent outputs
const unsignedPsbt = ({details, is_all_known, scenario}) => {
  const funding = ref.serializeTx({
    inputs: [{id: 'ab'.repeat(32), vout: 0}],
    outputs: details.map(n => ({script: n.script, value: tokens})),
  });

  const id = ref.txId(funding);

  const total = tokens * details.length - fee;
  const each = Math.floor(total / scenario.outputs);

  const unsigned = createPsbt({
    outputs: Array.from({length: scenario.outputs}).map((_, i) => ({
      script: `0014${bufferAsHex(from([i])).repeat(20)}`,
      tokens: each,
    })),
    utxos: details.map((_, vout) => ({id, vout})),
  });

  const attributes = [];

  scenario.inputs.forEach((input, vin) => {
    if (is_all_known || input.is_known) {
      attributes.push({
        vin,
        type: '01',
        value: witnessUtxo(details[vin].script),
      });
    }

    if (input.sighash !== undefined) {
      attributes.push({
        vin,
        type: '03',
        value: bufferAsHex(from([input.sighash, 0, 0, 0])),
      });
    }
  });

  const withAttributes = updatePsbt({
    additional_attributes: attributes,
    psbt: unsigned.psbt,
  });

  const musig = details.filter(n => !!n.participant_keys);

  const participants = musig
    .map(n => n.participant_keys)
    .filter((keys, i, all) => {
      return all.findIndex(n => n.join() === keys.join()) === i;
    })
    .map(keys => ({participant_keys: keys}));

  const taprootInputs = details
    .map((n, vin) => ({...n, vin}))
    .filter(n => !!n.internal_key)
    .map(n => ({
      internal_key: n.internal_key,
      leaf_scripts: !n.leaf ? [] : [{
        control_block: n.control_block,
        script: n.leaf,
      }],
      vin: n.vin,
    }));

  return {
    funding,
    prevouts: details.map(n => ({script: n.script, value: tokens})),
    psbt: updatePsbt({
      musig2_participants: !participants.length ? undefined : participants,
      psbt: withAttributes.psbt,
      taproot_inputs: taprootInputs,
    }).psbt,
  };
};

/** Make the PSBT of a scenario, with each input in its signing state

  The signing states come from signing a copy that knows every spent output
  with every key, then keeping only the fields of each input's state:
  - fresh: nothing signed
  - nonces: the public nonces of all but the last MuSig2 participant
  - partial: every nonce and the partial signatures of all but the last
  - complete: every nonce and partial signature, not yet aggregated
  - signed: the aggregated or single key signature, keeping the rounds
  - bare: the aggregated or single key signature, without the rounds

  Inputs with stray fields also get a nonce and partial signature of a key
  that isn't a participant.

  {
    [is_all_known]: <Every Spent Output Is Known Bool>
    scenario: <Scenario Object>
  }

  @returns
  {
    details: [<Input Details Object>]
    prevouts: [{
      script: <Output Script Hex String>
      value: <Output Value Number>
    }]
    psbt: <PSBT Hex String>
    wifs: [<WIF of Every Key in the Pool String>]
  }
*/
module.exports = ({is_all_known, scenario}) => {
  const details = scenario.inputs.map(detailsOf);

  const wifs = Array.from({length: keyPoolSize}).map((_, i) => keyOf(i).wif);

  const known = unsignedPsbt({details, scenario, is_all_known: true});

  const fullySigned = signPsbt({
    network,
    allowed_sighash_types: allSigHashes,
    psbt: known.psbt,
    signing_keys: wifs,
  });

  const signedInputs = decodePsbt({psbt: fullySigned.psbt}).inputs;

  const target = unsignedPsbt({details, is_all_known, scenario});

  const musig2Nonces = [];
  const musig2Partials = [];
  const signatures = [];
  const taprootSignatures = [];

  scenario.inputs.forEach((input, vin) => {
    const signed = signedInputs[vin];
    const {state} = input;

    const lastKey = (details[vin].participant_keys || []).slice(-1)[0];
    const isLast = n => n.participant_key === lastKey;

    // Fields of a key that isn't a participant copy a participant's values
    const [nonce] = signed.musig2_public_nonces || [];
    const [partial] = signed.musig2_partial_signatures || [];

    if (input.has_stray && !!nonce && !!partial) {
      const stray = {participant_key: details[vin].other_key, vin};

      musig2Nonces.push({...nonce, ...stray});
      musig2Partials.push({...partial, ...stray});
    }

    if (['nonces', 'partial', 'complete', 'signed'].includes(state)) {
      (signed.musig2_public_nonces || [])
        .filter(n => state !== 'nonces' || !isLast(n))
        .forEach(n => musig2Nonces.push({...n, vin}));
    }

    if (['partial', 'complete', 'signed'].includes(state)) {
      (signed.musig2_partial_signatures || [])
        .filter(n => state !== 'partial' || !isLast(n))
        .forEach(n => musig2Partials.push({...n, vin}));
    }

    // Exit early when the input is not signed
    if (!['bare', 'complete', 'signed'].includes(state)) {
      return;
    }

    // A complete MuSig2 input has no aggregated signature yet
    if (state === 'complete' && !!details[vin].participant_keys) {
      return;
    }

    (signed.partial_sig || []).forEach(n => {
      return signatures.push({
        vin,
        public_key: n.public_key,
        signature: bufferAsHex(encodeSignature({
          flag: n.hash_type,
          signature: n.signature,
        })),
      });
    });

    if (!!signed.taproot_key_spend_sig || !!signed.taproot_script_signatures) {
      taprootSignatures.push({
        vin,
        key_spend_sig: !signed.taproot_key_spend_sig ? undefined : withType(
          signed.taproot_key_spend_sig,
          signed.taproot_key_spend_sig_hash_type
        ),
        script_signatures: (signed.taproot_script_signatures || []).map(n => {
          return {...n, signature: withType(n.signature, n.hash_type)};
        }),
      });
    }

    return;
  });

  const {psbt} = updatePsbt({
    musig2_partial_signatures: musig2Partials,
    musig2_public_nonces: musig2Nonces,
    psbt: target.psbt,
    signatures,
    taproot_inputs: taprootSignatures,
  });

  return {details, psbt, wifs, prevouts: target.prevouts};
};
