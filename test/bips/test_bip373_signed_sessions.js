const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');

const {aggregate} = scenarios;
const {derived} = scenarios;
const {fundedPsbt} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {pks} = scenarios;
const {value} = scenarios;
const {xOnlyOf} = scenarios;

const anyoneCanPaySingle = 0x83;
const fingerprint = ref.fingerprint(aggregate);
const invalidSignature = '11'.repeat(64);
const network = 'regtest';
const path = [4, 5];
const wifs = keys.map(n => n.wif);

// The aggregate key is the internal key, and a key derived from it is the
// key of a leaf, so the input has a key spend session and a leaf session
const child = derived(path);
const script = `20${xOnlyOf(child.key)}ac`;
const leafHash = ref.tapLeafHash(script);

const output = ref.taprootOutput({
  internal_key: xOnlyOf(aggregate),
  root: leafHash,
});

// A PSBT with both sessions, updated with what signers need
const twoSessions = () => {
  const funded = fundedPsbt({spends: [{value, script: output.script}]});

  const {psbt} = updatePsbt({
    bip32_derivations: [{fingerprint, path: 'm/4/5', public_key: child.key}],
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
    taproot_inputs: [{
      internal_key: xOnlyOf(aggregate),
      leaf_scripts: [{
        script,
        control_block: ref.controlBlock({
          internal_key: xOnlyOf(aggregate),
          parity: output.parity,
        }),
      }],
      vin: 0,
    }],
  });

  const sessions = musig2Sessions({psbt}).sessions;

  return {
    psbt,
    key_spend: sessions.find(n => !n.leaf_hash),
    leaf: sessions.find(n => !!n.leaf_hash),
    prevouts: funded.prevouts,
  };
};

// Every participant's nonce and partial signature for a session, made with
// the reference code as other software would, with the aggregated signature
const roundOf = session => {
  const rounds = flows.externalNonces({
    aggregate_key: session.aggregate_key,
    leaf_hash: session.leaf_hash,
    signers: keys,
  });

  const args = {
    keys: pks,
    message: session.message,
    nonces: rounds.map(n => n.secret.public_nonce),
    tweaks: session.tweaks,
  };

  const partials = flows.externalPartials({
    ...args,
    rounds,
    aggregate_key: session.aggregate_key,
    leaf_hash: session.leaf_hash,
    nonces: rounds.map(n => n.secret),
  });

  return {
    musig2_partial_signatures: partials,
    musig2_public_nonces: rounds.map(n => n.update),
    signature: ref.partialSigAgg({
      ...args,
      signatures: partials.map(n => n.partial_signature),
    }),
  };
};

// BIP 373 Signer: rounds are made for each aggregate key signature that the
// signer wants. A leaf signature that exists is no reason to skip the key
// spend, which is a separate signature for another tweaked key.
test('A signed leaf session leaves the key spend to be signed', () => {
  const spend = twoSessions();
  const leaf = roundOf(spend.leaf);

  const {psbt} = updatePsbt({
    psbt: spend.psbt,
    taproot_inputs: [{
      script_signatures: [{
        leaf_hash: leafHash,
        public_key: xOnlyOf(child.key),
        signature: leaf.signature,
      }],
      vin: 0,
    }],
  });

  deepEqual(
    musig2Sessions({psbt}).sessions.map(n => n.leaf_hash),
    [undefined],
    'Only the key spend session is left'
  );

  const signed = signPsbt({psbt, network, signing_keys: wifs});
  const finalized = finalizePsbt({psbt: signed.psbt});
  const [[signature]] = flows.finalWitnesses(finalized.psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: spend.prevouts,
    public_key: output.output_key,
  }), true, 'Valid key spend signature');

  return;
});

// BIP 373 Signer: a key spend signature completes only the key spend
// session, so the sessions of leaves are still listed
test('A signed key spend session leaves the leaf session', () => {
  const spend = twoSessions();

  const {signature} = roundOf(spend.key_spend);

  const {psbt} = updatePsbt({
    psbt: spend.psbt,
    taproot_inputs: [{key_spend_sig: signature, vin: 0}],
  });

  deepEqual(
    musig2Sessions({psbt}).sessions.map(n => n.leaf_hash),
    [leafHash],
    'Only the leaf session is left'
  );

  return;
});

// BIP 174 Input Finalizer: if the input has enough data to pass validation
// it must construct the final script witness. BIP 373 Finalizer: it may do
// PartialSigAgg if the final signer has not. Every valid partial signature
// is there, so an invalid key spend signature is not PartialSigAgg's result
// and does not stop the input from being finalized with a valid signature.
test('Partial signatures finalize past an invalid key spend signature', () => {
  const spend = twoSessions();

  const updated = updatePsbt({
    ...roundOf(spend.key_spend),
    psbt: spend.psbt,
  });

  // Other software added a key spend signature that is not valid
  const psbt = flows.withRawPair({
    psbt: updated.psbt,
    type: '13',
    value: invalidSignature,
  });

  const finalized = finalizePsbt({psbt});
  const [[signature]] = flows.finalWitnesses(finalized.psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: spend.prevouts,
    public_key: output.output_key,
  }), true, 'Valid key spend signature from the partial signatures');

  return;
});

// BIP 174 Input Finalizer and BIP 373 Finalizer, as above, for a leaf: the
// partial signatures of the leaf session give a valid script signature
test('Partial signatures finalize past an invalid leaf signature', () => {
  const spend = twoSessions();

  const {psbt} = updatePsbt({
    ...roundOf(spend.leaf),
    psbt: spend.psbt,
    taproot_inputs: [{
      script_signatures: [{
        leaf_hash: leafHash,
        public_key: xOnlyOf(child.key),
        signature: invalidSignature,
      }],
      vin: 0,
    }],
  });

  const finalized = finalizePsbt({psbt});
  const [[signature]] = flows.finalWitnesses(finalized.psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    leaf_hash: leafHash,
    prevouts: spend.prevouts,
    public_key: xOnlyOf(child.key),
  }), true, 'Valid script signature from the partial signatures');

  return;
});

// BIP 174 Signer: an unacceptable sighash type fails signing, but only for
// an input being signed. A session that has its signature needs no rounds,
// so its sighash type is never used to sign.
test('A signed session with a sighash type not allowed is skipped', () => {
  const funded = fundedPsbt({spends: [{value, script: output.script}]});

  const updated = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
  });

  const withSigHash = flows.withRawPair({
    psbt: updated.psbt,
    type: '03',
    value: '83000000',
    vin: 0,
  });

  const psbt = flows.withRawPair({
    psbt: withSigHash,
    type: '13',
    value: `${invalidSignature}${anyoneCanPaySingle.toString(16)}`,
    vin: 0,
  });

  deepEqual(musig2Sessions({psbt}).sessions, [], 'No sessions to sign');

  const signed = signPsbt({psbt, network, signing_keys: wifs});

  deepEqual(inputOf(signed.psbt), inputOf(psbt), 'Nothing is added');

  return;
});
