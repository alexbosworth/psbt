const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');

const {externalNonces} = flows;
const {externalPartials} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {messageOf} = scenarios;
const {pks} = scenarios;
const {scenario} = scenarios;
const {xOnlyOf} = scenarios;

// BIP 341: the hash types that are defined
const defined = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

// BIP 341: any other hash_type value makes a signature invalid
const undefinedTypes = [0x04, 0x20, 0x41, 0x80, 0x84, 0xff];

const hex = n => `0x${n.toString(16).padStart(2, '0')}`;

// Sign with every participant, allowing a sighash type
const signAll = (psbt, sighash) => signPsbt({
  psbt,
  allowed_sighash_types: [sighash],
  network: 'regtest',
  signing_keys: keys.map(n => n.wif),
}).psbt;

// The final witness of the first input
const finalWitness = psbt => {
  return flows.finalWitnesses(finalizePsbt({psbt}).psbt)[0];
};

// Whether an input has any MuSig2 signature
const hasSignature = input => {
  return !!input.musig2_partial_signatures ||
    !!input.taproot_key_spend_sig ||
    !!input.taproot_script_signatures;
};

defined.forEach(type => {
  ['internal key', 'leaf key'].forEach(kind => {
    // BIP 341: signature is 64 bytes for default, else 65 with hash_type
    test(`Hash type ${hex(type)} gives a valid sig for the ${kind}`, () => {
      const spend = scenario(kind, {sighash: type});

      const [signature] = finalWitness(signAll(spend.psbt, type));

      // BIP 341: SIGHASH_DEFAULT signatures are 64 bytes
      equal(signature.length, !type ? 128 : 130, 'Signature size');

      // BIP 341: a 65 byte signature ends with its hash_type
      if (!!type) {
        equal(signature.slice(128), type.toString(16).padStart(2, '0'));
      }

      equal(flows.isValidSignature({
        signature,
        leaf_hash: spend.leaf_hash,
        prevouts: spend.prevouts,
        psbt: spend.psbt,
        public_key: spend.signing_key,
      }), true, 'Signature is valid for the BIP 341 message of its type');

      return;
    });
  });

  // BIP 341: the message of a MuSig2 session commits to its hash type
  test(`Session message for hash type ${hex(type)} is BIP 341 hash`, () => {
    const spend = scenario('derived internal key', {sighash: type});

    const [session] = musig2Sessions({
      allowed_sighash_types: [type],
      psbt: spend.psbt,
    }).sessions;

    equal(session.message, messageOf({...spend, hash_type: type}));

    return;
  });

  // BIP 373 Finalizer: the aggregate signature uses the input hash type
  test(`Partial sigs of other software for ${hex(type)} finalize`, () => {
    const spend = scenario('internal key', {sighash: type});
    const message = messageOf({...spend, hash_type: type});

    const rounds = externalNonces({
      aggregate_key: spend.aggregate_key,
      signers: keys,
    });

    const nonces = rounds.map(n => n.update);

    const {psbt} = updatePsbt({
      musig2_partial_signatures: externalPartials({
        message,
        rounds,
        nonces,
        aggregate_key: spend.aggregate_key,
        keys: pks,
        tweaks: spend.tweaks,
      }),
      musig2_public_nonces: nonces,
      psbt: spend.psbt,
    });

    const [signature] = finalWitness(psbt);

    equal(signature.length, !type ? 128 : 130, 'Signature size');

    equal(flows.isValidSignature({
      psbt,
      signature,
      prevouts: spend.prevouts,
      public_key: spend.signing_key,
    }), true, 'Aggregated signature is valid for the input hash type');

    return;
  });
});

undefinedTypes.forEach(type => {
  // BIP 341: an undefined hash_type cannot make a valid signature
  test(`Undefined hash type ${hex(type)} is not signed`, () => {
    const spend = scenario('internal key', {sighash: type});

    let signed;

    try {
      signed = signAll(spend.psbt, type);
    } catch (err) {
      // Refusing to sign is how a signer fails (BIP 174)
      return;
    }

    equal(hasSignature(inputOf(signed)), false, 'No signature is made');

    return;
  });

  // BIP 341: there is no message to sign for an undefined hash_type
  test(`Undefined hash type ${hex(type)} gives no MuSig2 session`, () => {
    const spend = scenario('internal key', {sighash: type});

    let sessions = [];

    try {
      sessions = musig2Sessions({
        allowed_sighash_types: [type],
        psbt: spend.psbt,
      }).sessions;
    } catch (err) {
      return;
    }

    equal(sessions.length, 0, 'No session gives a message to sign');

    return;
  });
});

// BIP 174 Signer: if a sighash type is unacceptable the signer must fail
test('A sighash type that is not allowed fails signing', () => {
  const spend = scenario('internal key', {sighash: 0x83});

  throws(() => signPsbt({
    network: 'regtest',
    psbt: spend.psbt,
    signing_keys: keys.map(n => n.wif),
  }));

  return;
});

// BIP 341: SIGHASH_SINGLE without a matching output is invalid
test('SIGHASH_SINGLE without an output at its index is not signed', () => {
  const first = ref.taprootOutput({
    internal_key: xOnlyOf(scenarios.aggregate),
  });

  const spends = [
    {script: first.script, value: scenarios.value},
    {script: first.script, value: scenarios.value},
  ];

  const funded = flows.fundedPsbt({spends});
  const tx = decodePsbt({psbt: funded.psbt});
  const [, second] = ref.parseTx(tx.unsigned_transaction).inputs;

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
    sighashes: [{id: second.id, sighash: 0x03, vout: second.vout}],
  });

  let signed;

  try {
    signed = signAll(psbt, 0x03);
  } catch (err) {
    return;
  }

  // BIP 341: with SIGHASH_SINGLE, the input index must have an output
  equal(hasSignature(inputOf(signed, 1)), false, 'No signature for input 1');

  return;
});
