const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');

const {aggregate} = scenarios;
const {fundedPsbt} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {pks} = scenarios;
const {value} = scenarios;
const {xOnlyOf} = scenarios;

const anyoneCanPayAll = 0x81;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const network = 'regtest';
const sigHashAll = 0x01;
const unknownType = 'f0aa';

// The aggregate key is the internal key of an output without scripts
const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});

// A raw field of other software that the updater does not know
const unknownField = {type: unknownType, value: '00', vin: 0};

// The participants of the aggregate key
const expectedParticipants = [{
  aggregate_key: aggregate,
  participant_keys: pks,
}];

// The final key spend signature of an input
const finalSignature = (psbt, vin = 0) => {
  const finalized = finalizePsbt({psbt});

  return flows.finalWitnesses(finalized.psbt)[vin][0];
};

// DER encoding of an integer for an ECDSA signature
const derInteger = hex => {
  let bytes = hexAsBuffer(hex);

  while (bytes.length > 1 && !bytes[0] && !(bytes[1] & 0x80)) {
    bytes = bytes.subarray(1);
  }

  if (bytes[0] & 0x80) {
    bytes = Buffer.concat([from([0]), bytes]);
  }

  return Buffer.concat([from([2, bytes.length]), bytes]);
};

// A DER ECDSA signature with its hash type, from a 64 byte r and s
const derSignature = ({hash_type, signature}) => {
  const body = Buffer.concat([
    derInteger(signature.slice(0, 64)),
    derInteger(signature.slice(64)),
  ]);

  return Buffer.concat([from([0x30, body.length]), body, from([hash_type])])
    .toString('hex');
};

// BIP 373 Updater: the aggregate key is found once the spent output is
// known, which BIP 174 Updater adds from the funding transaction. A funding
// transaction given in the same call as raw fields and participants counts.
test('Participants are found with a funding transaction in the call', () => {
  const funding = ref.serializeTx({
    inputs: [{id: 'ab'.repeat(32), vout: 0}],
    outputs: [{value, script: output.script}],
  });

  const unsigned = createPsbt({
    outputs: [{script: flows.changeScript, tokens: value - flows.fee}],
    utxos: [{id: ref.txId(funding), vout: 0}],
  });

  const {psbt} = updatePsbt({
    additional_attributes: [unknownField],
    musig2_participants: [{participant_keys: pks}],
    psbt: unsigned.psbt,
    transactions: [funding],
  });

  const input = inputOf(psbt);

  equal(input.witness_utxo.script_pub, output.script, 'Witness UTXO');
  equal(input.taproot_internal_key, xOnlyOf(aggregate), 'Internal key');
  deepEqual(input.musig2_participants, expectedParticipants, 'Participants');

  return;
});

// BIP 373 Finalizer: nonces and partial signatures made by other software
// aggregate into a BIP 340 signature, also when the updater adds them with
// raw fields and participants in one call
test('Nonces and partial signatures in the same call finalize', () => {
  const funded = fundedPsbt({spends: [{value, script: output.script}]});

  const withParticipants = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
  });

  const [session] = musig2Sessions({psbt: withParticipants.psbt}).sessions;

  const rounds = flows.externalNonces({
    aggregate_key: session.aggregate_key,
    signers: keys,
  });

  const partials = flows.externalPartials({
    rounds,
    aggregate_key: session.aggregate_key,
    keys: pks,
    message: session.message,
    nonces: rounds.map(n => n.secret),
    tweaks: session.tweaks,
  });

  const {psbt} = updatePsbt({
    additional_attributes: [unknownField],
    musig2_partial_signatures: partials,
    musig2_participants: [{participant_keys: pks}],
    musig2_public_nonces: rounds.map(n => n.update),
    psbt: funded.psbt,
  });

  const input = inputOf(psbt);

  equal(input.musig2_public_nonces.length, pks.length, 'Every nonce');
  equal(input.musig2_partial_signatures.length, pks.length, 'Every partial');

  equal(flows.isValidSignature({
    psbt,
    prevouts: funded.prevouts,
    public_key: output.output_key,
    signature: finalSignature(psbt),
  }), true, 'Valid BIP 340 signature');

  return;
});

// BIP 174 Signer: a signer signs with the PSBT_IN_SIGHASH_TYPE of the input,
// and BIP 341: the message commits to that hash type. A sighash type given
// in the same call as raw fields and participants is the one signed.
test('A sighash type given in the same call is the one signed', () => {
  const funded = fundedPsbt({spends: [{value, script: output.script}]});
  const tx = decodePsbt({psbt: funded.psbt}).unsigned_transaction;
  const [spent] = ref.parseTx(tx).inputs;

  const {psbt} = updatePsbt({
    additional_attributes: [unknownField],
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
    sighashes: [{id: spent.id, sighash: anyoneCanPayAll, vout: spent.vout}],
  });

  equal(inputOf(psbt).sighash_type, anyoneCanPayAll, 'Sighash type is set');

  const [session] = musig2Sessions({
    psbt,
    allowed_sighash_types: [anyoneCanPayAll],
  }).sessions;

  equal(session.message, ref.sigHash({
    hash_type: anyoneCanPayAll,
    prevouts: funded.prevouts,
    transaction: tx,
    vin: 0,
  }), 'BIP 341 message of the sighash type');

  const signed = signPsbt({
    psbt,
    network,
    allowed_sighash_types: [anyoneCanPayAll],
    signing_keys: keys.map(n => n.wif),
  });

  const signature = finalSignature(signed.psbt);

  equal(signature.slice(128), '81', 'The signature has the sighash type');

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: funded.prevouts,
    public_key: output.output_key,
  }), true, 'Valid BIP 340 signature');

  return;
});

// BIP 373 Updater: output participants are added for an aggregate internal
// key, also when that internal key and the script tree are raw output fields
// in the same call (BIP 371 PSBT_OUT_TAP_INTERNAL_KEY, PSBT_OUT_TAP_TREE)
test('Raw output taproot fields in the same call find participants', () => {
  const leafScript = `20${xOnlyOf(ref.keyPair('leaf').public_key)}ac`;

  const paid = ref.taprootOutput({
    internal_key: xOnlyOf(aggregate),
    root: ref.tapLeafHash(leafScript),
  });

  const spent = ref.taprootOutput({
    internal_key: xOnlyOf(ref.keyPair('spent').public_key),
  });

  const funded = fundedPsbt({
    outputs: [{script: paid.script, value: value - flows.fee}],
    spends: [{value, script: spent.script}],
  });

  // BIP 371 tap tree: <depth> <leaf version> <script length> <script>
  const tree = [
    '00',
    'c0',
    ref.compactSize(leafScript.length / 2).toString('hex'),
    leafScript,
  ].join('');

  const {psbt} = updatePsbt({
    additional_attributes: [
      {type: '05', value: xOnlyOf(aggregate), vout: 0},
      {type: '06', value: tree, vout: 0},
    ],
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
  });

  const [paying] = decodePsbt({psbt}).outputs;

  equal(paying.taproot_internal_key, xOnlyOf(aggregate), 'Raw internal key');
  deepEqual(paying.musig2_participants, expectedParticipants, 'Participants');

  return;
});

// BIP 174 Updater adds what it knows, and a signature given with the update
// keeps its hash type, whatever MuSig2 fields are added to other inputs in
// the same call
test('An ECDSA signature in the same call is kept with its type', () => {
  const single = ref.keyPair('single');
  const hash = ref.hash160(hexAsBuffer(single.public_key)).toString('hex');
  const p2wpkh = `0014${hash}`;

  const funded = fundedPsbt({
    spends: [{value, script: output.script}, {value, script: p2wpkh}],
  });

  const signed = signPsbt({
    network,
    psbt: funded.psbt,
    signing_keys: [single.wif],
  });

  const [partial] = inputOf(signed.psbt, 1).partial_sig;

  const {psbt} = updatePsbt({
    additional_attributes: [unknownField],
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
    signatures: [{
      public_key: partial.public_key,
      signature: derSignature({...partial, hash_type: sigHashAll}),
      vin: 1,
    }],
  });

  deepEqual(inputOf(psbt, 0).musig2_participants, expectedParticipants);

  deepEqual(
    inputOf(psbt, 1).partial_sig,
    inputOf(signed.psbt, 1).partial_sig,
    'The signature is kept'
  );

  equal(inputOf(psbt, 1).sighash_type, sigHashAll, 'Type of the signature');

  return;
});

// BIP 174: key-value pairs of other software are kept, so a raw MuSig2
// participants field of another aggregate key stays next to the participants
// that the updater adds
test('A raw participants field of another aggregate key is kept', () => {
  const other = scenarios.setOf([61, 62]);
  const funded = fundedPsbt({spends: [{value, script: output.script}]});

  const {psbt} = updatePsbt({
    additional_attributes: [{
      type: `1a${other.aggregate}`,
      value: other.pks.join(''),
      vin: 0,
    }],
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
  });

  const fields = inputOf(psbt).musig2_participants
    .map(n => n.aggregate_key)
    .sort();

  deepEqual(fields, [aggregate, other.aggregate].sort(), 'Both fields');

  return;
});
