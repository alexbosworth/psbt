const {equal} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const isValidFinalSignature = require('./macros/final_signature_check');
const psbtOfScenario = require('./macros/psbt_of_scenario');
const {signPsbt} = require('./../../');

const allSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const network = 'regtest';

// BIP 341, BIP 373 and BIP 174: with every key and every spent output, each
// input that a signer can complete is signed and finalized, and every final
// taproot signature verifies against its BIP 341 message. A MuSig2 input
// where a participant has a nonce but no partial signature can't be
// completed without that participant's secret nonce.
test('Signing with every key finalizes to valid signatures', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario, is_all_known: true});

      const signed = signPsbt({
        network,
        allowed_sighash_types: allSigHashes,
        psbt: built.psbt,
        signing_keys: built.wifs,
      });

      const {psbt} = finalizePsbt({is_partial: true, psbt: signed.psbt});

      const inputs = decodePsbt({psbt}).inputs;

      scenario.inputs.forEach((input, vin) => {
        const isFinal = !!inputs[vin].final_scriptwitness;

        // Only an input waiting on a participant's secret nonce can be left
        // unfinalized, unless another leaf key completes it
        const isWaiting = ['nonces', 'partial'].includes(input.state);

        if (!isWaiting || !input.kind.startsWith('musig')) {
          equal(isFinal, true, `Input ${vin} is finalized`);
        }

        // Exit early when there's no taproot signature to check
        if (!isFinal || input.kind === 'p2wpkh') {
          return;
        }

        equal(isValidFinalSignature({
          psbt,
          vin,
          output_key: built.details[vin].output_key,
          prevouts: built.prevouts,
        }), true, `Input ${vin} has a valid signature`);
      });
    },
  });

  return;
});
