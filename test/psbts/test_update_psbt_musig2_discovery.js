const {createHash} = require('node:crypto');
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {aggregateKeys} = require('./../../musig2');
const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {derivePublicKey} = require('./../../bip32');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {musig2ChainCode} = require('./../../bip32/constants');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {sortKeys} = require('./../../musig2');
const {taprootCommitment} = require('./../../utxos');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const network = 'bitcoin';
const path = 'm/0/1';
const sha256 = data => createHash('sha256').update(data).digest();
const xOnlyOf = key => key.slice(2);

const [first, second] = vectors.participants;

const {sorted} = sortKeys({
  public_keys: [first, second].map(n => hexAsBuffer(n.public_key)),
});

const participantKeys = sorted.map(bufferAsHex);
const participants = [{participant_keys: participantKeys}];
const wifs = [first, second].map(n => n.mainnet_wif);

const aggregate = aggregateKeys({public_keys: sorted, tweaks: []}).point;

// The fingerprint of the aggregate key is the start of its hash160
const fingerprint = bufferAsHex(createHash('ripemd160')
  .update(sha256(aggregate))
  .digest()
  .subarray(0, 4));

const child = bufferAsHex(derivePublicKey({
  path,
  chain_code: hexAsBuffer(musig2ChainCode),
  public_key: aggregate,
}).public_key);

// A PSBT with an input that spends an output script
const spending = script => {
  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 50000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const amount = hexAsBuffer('a086010000000000');
  const output = hexAsBuffer(script);

  return updatePsbt({
    additional_attributes: [{
      type: '01',
      value: bufferAsHex(concat([amount, from([output.length]), output])),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  }).psbt;
};

// Sign with every participant and finalize the spend
const signed = psbt => {
  const {psbt: done} = signPsbt({network, psbt, signing_keys: wifs});

  return extractTransaction({psbt: finalizePsbt({psbt: done}).psbt});
};

test('A child of an aggregate key is found with its derivation', () => {
  const psbt = spending(`5120${xOnlyOf(child)}`);

  // The fingerprint is found whatever the case of its hex
  [fingerprint, fingerprint.toUpperCase()].forEach(fp => {
    const updated = updatePsbt({
      psbt,
      bip32_derivations: [{path, fingerprint: fp, public_key: child}],
      musig2_participants: participants,
    });

    const [input] = decodePsbt({psbt: updated.psbt}).inputs;

    const [origin] = input.bip32_derivations;

    equal(input.musig2_participants.length, 1, 'Participants are added');
    equal(origin.fingerprint, fingerprint, 'The child gets its origin');
    equal(origin.public_key, xOnlyOf(child), 'The origin is for the child');

    const [session] = musig2Sessions({psbt: updated.psbt}).sessions;

    equal(session.public_key, xOnlyOf(child), 'Signs as the child key');

    equal(!!signed(updated.psbt).transaction, true, 'The spend is signed');
  });

  return;
});

test('An aggregate internal key without scripts is found', () => {
  const {output_key} = taprootCommitment({
    internal_key: xOnlyOf(bufferAsHex(aggregate)),
  });

  // Only the participants are given, not the internal key
  const updated = updatePsbt({
    musig2_participants: participants,
    psbt: spending(`5120${output_key}`),
  });

  const [input] = decodePsbt({psbt: updated.psbt}).inputs;

  equal(input.taproot_internal_key, xOnlyOf(bufferAsHex(aggregate)), 'Key');
  equal(input.musig2_participants.length, 1, 'Participants are added');

  const [session] = musig2Sessions({psbt: updated.psbt}).sessions;

  equal(session.is_internal_key, true, 'Signs as the internal key');
  equal(session.public_key, output_key, 'Signs for the output key');

  equal(!!signed(updated.psbt).transaction, true, 'The spend is signed');

  return;
});

test('An output paying an aggregate internal key gets its fields', () => {
  const {output_key} = taprootCommitment({
    internal_key: xOnlyOf(bufferAsHex(aggregate)),
  });

  const unsigned = createPsbt({
    outputs: [{script: `5120${output_key}`, tokens: 50000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const updated = updatePsbt({
    musig2_participants: participants,
    psbt: unsigned.psbt,
  });

  const [output] = decodePsbt({psbt: updated.psbt}).outputs;

  const [added] = output.musig2_participants;

  equal(output.taproot_internal_key, xOnlyOf(bufferAsHex(aggregate)), 'Key');
  equal(added.participant_keys.join(), participantKeys.join(), 'Signers');

  return;
});
