const {equal} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const isValidFinalSignature = require('./macros/final_signature_check');
const {keyOf} = require('./macros/scenario');
const {keyPoolSize} = require('./macros/scenario');
const {musig2Sessions} = require('./../../');
const psbtOfScenario = require('./macros/psbt_of_scenario');
const ref = require('./../bips/macros/reference');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const allSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

// BIP 373: a session is the participants of an aggregate key signing for a
// key spend or a leaf, with the BIP 341 message of its input. A session
// that already has its signature isn't listed, and its nonces and partial
// signatures are only those of its participants. A signer that isn't this
// library completes listed sessions to signatures that finalize.
test('MuSig2 sessions have BIP 341 messages and complete elsewhere', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario, is_all_known: true});

      const {sessions} = musig2Sessions({
        allowed_sighash_types: allSigHashes,
        psbt: built.psbt,
      });

      const {inputs} = decodePsbt({psbt: built.psbt});
      const transaction = decodePsbt({psbt: built.psbt}).unsigned_transaction;

      sessions.forEach(session => {
        const input = inputs[session.vin];

        const message = ref.sigHash({
          transaction,
          hash_type: input.sighash_type || 0,
          leaf_hash: session.leaf_hash,
          prevouts: built.prevouts,
          vin: session.vin,
        });

        equal(session.message, message, 'The session signs its message');

        const fields = [
          ...session.public_nonces,
          ...session.partial_signatures,
        ];

        fields.forEach(n => {
          equal(
            session.participant_keys.includes(n.participant_key),
            true,
            'A field of the session is from a participant'
          );
        });

        // A session with its signature already is not listed
        const isKeySpend = session.leaf_hash === undefined;

        const isSigned = isKeySpend ? !!input.taproot_key_spend_sig :
          !!(input.taproot_script_signatures || []).find(n => {
            return n.leaf_hash === session.leaf_hash &&
              n.public_key === session.public_key;
          });

        equal(isSigned, false, 'A listed session is not signed yet');
      });

      // Sessions without any rounds yet are completed by the reference
      const fresh = sessions.filter(session => {
        return !session.public_nonces.length;
      });

      // Keys by participant key, from the key pool
      const pool = Array.from({length: keyPoolSize}).map((_, i) => keyOf(i));

      const privateKeys = new Map(pool.map(n => {
        return [n.public_key, n.private_key];
      }));

      fresh.forEach(session => {
        const rounds = session.participant_keys.map(key => ({
          key,
          secret: ref.nonceGen(),
        }));

        const nonces = rounds.map(n => n.secret.public_nonce);

        const field = {
          aggregate_key: session.aggregate_key,
          leaf_hash: session.leaf_hash,
          vin: session.vin,
        };

        const updated = updatePsbt({
          musig2_partial_signatures: rounds.map(n => ({
            ...field,
            participant_key: n.key,
            partial_signature: ref.sign({
              nonces,
              keys: session.participant_keys,
              message: session.message,
              private_key: privateKeys.get(n.key),
              secret: n.secret,
              tweaks: session.tweaks,
            }),
          })),
          musig2_public_nonces: rounds.map(n => ({
            ...field,
            participant_key: n.key,
            public_nonce: n.secret.public_nonce,
          })),
          psbt: built.psbt,
        });

        // A leaf that another key checks too needs that key's signature
        const isMulti = scenario.inputs[session.vin].kind === 'musig_multi';

        const otherKey = built.details[session.vin].other_key;

        const otherWif = built.wifs[pool.findIndex(n => {
          return n.public_key === otherKey;
        })];

        const completed = !isMulti ? updated : signPsbt({
          network: 'regtest',
          allowed_sighash_types: allSigHashes,
          psbt: updated.psbt,
          signing_keys: [otherWif],
        });

        const {psbt} = finalizePsbt({is_partial: true, psbt: completed.psbt});

        const finalized = decodePsbt({psbt}).inputs[session.vin];

        equal(!!finalized.final_scriptwitness, true, 'The input is finalized');

        equal(isValidFinalSignature({
          psbt,
          output_key: built.details[session.vin].output_key,
          prevouts: built.prevouts,
          vin: session.vin,
        }), true, 'The completed session finalizes to a valid signature');
      });
    },
  });

  return;
});
