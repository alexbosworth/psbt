const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodePsbt} = require('./../../');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const keys = vectors.participants.map(n => n.public_key.toLowerCase());

// The nonces, partial signatures and key spend signature of a vector
const fieldsOf = psbt => {
  const [input] = decodePsbt({psbt}).inputs;

  return {
    key_spend_sig: input.taproot_key_spend_sig,
    partial_signatures: (input.musig2_partial_signatures || []).map(n => ({
      ...n,
      vin: 0,
    })),
    public_nonces: (input.musig2_public_nonces || []).map(n => ({
      ...n,
      vin: 0,
    })),
    script_signatures: (input.taproot_script_signatures || []).map(n => ({
      leaf_hash: n.leaf_hash,
      public_key: n.public_key,
      signature: n.signature,
    })),
  };
};

// Each spend vector is made by adding the fields of the next round
[[0, 1, 2], [3, 4, 5], [6, 7, 8], [9, 10, 11]].forEach(([a, b, c]) => {
  const {description} = vectors.valid[a];

  return test(`MuSig2 fields are added to a PSBT: ${description}`, () => {
    const nonces = fieldsOf(vectors.valid[b].psbt);
    const signed = fieldsOf(vectors.valid[c].psbt);

    const withNonces = updatePsbt({
      musig2_public_nonces: nonces.public_nonces,
      psbt: vectors.valid[a].psbt,
    });

    equal(withNonces.psbt, vectors.valid[b].psbt, 'Public nonces are added');

    const withSignatures = updatePsbt({
      musig2_partial_signatures: signed.partial_signatures,
      psbt: withNonces.psbt,
      taproot_inputs: [{
        key_spend_sig: signed.key_spend_sig,
        script_signatures: signed.script_signatures,
        vin: 0,
      }],
    });

    equal(withSignatures.psbt, vectors.valid[c].psbt, 'Signatures added');

    // Adding the same nonces again changes nothing
    const again = updatePsbt({
      musig2_public_nonces: nonces.public_nonces,
      psbt: withNonces.psbt,
    });

    equal(again.psbt, withNonces.psbt, 'Nonces are set again');

    return;
  });
});

test('Upper case MuSig2 fields are added as lower case', () => {
  const {public_nonces} = fieldsOf(vectors.valid[1].psbt);

  const {psbt} = updatePsbt({
    musig2_public_nonces: public_nonces.map(n => ({
      ...n,
      aggregate_key: n.aggregate_key.toUpperCase(),
      participant_key: n.participant_key.toUpperCase(),
      public_nonce: n.public_nonce.toUpperCase(),
    })),
    psbt: vectors.valid[0].psbt,
  });

  equal(psbt, vectors.valid[1].psbt, 'Upper case nonces are added');

  return;
});

test('MuSig2 participants are added to inputs with a spent output', () => {
  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: keys}],
    psbt: '70736274ff01005202000000015686dff400165f4e040a5855f658093472c9bcf8108b272a5d31f181f7b4ffb10100000000fdffffff0118ddf50500000000160014c9123e06e8d7f0966c5d1cd0f933002d4eb757cd00000000000000',
  });

  const [input] = decodePsbt({psbt}).inputs;

  equal(input.musig2_participants, undefined, 'No participants are added');

  return;
});

test('MuSig2 participants have to be valid public keys', () => {
  throws(
    () => updatePsbt({
      musig2_participants: [{participant_keys: [`02${'ff'.repeat(32)}`]}],
      psbt: vectors.valid[0].psbt,
    }),
    new Error('ExpectedValidMusig2ParticipantKeysToUpdatePsbt'),
    'Invalid participant keys are rejected'
  );

  return;
});

test('A MuSig2 public nonce for an invalid key is rejected', () => {
  const {public_nonces} = fieldsOf(vectors.valid[1].psbt);

  throws(
    () => updatePsbt({
      musig2_public_nonces: [{
        ...public_nonces[0],
        participant_key: `02${'ff'.repeat(32)}`,
      }],
      psbt: vectors.valid[0].psbt,
    }),
    new Error('ExpectedValidMusig2ParticipantPublicKey'),
    'A nonce of an invalid participant key is rejected'
  );

  return;
});
