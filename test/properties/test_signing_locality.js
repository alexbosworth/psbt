const {equal} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const {decodePsbt} = require('./../../');
const psbtOfScenario = require('./macros/psbt_of_scenario');
const {signersOf} = require('./macros/scenario');
const {signPsbt} = require('./../../');

const anyoneCanPay = 0x80;
const network = 'regtest';
const taprootSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

// BIP 341 and BIP 143: an ANYONECANPAY signature commits only to its own
// input and spent output, and a BIP 143 signature only to its own amount. A
// signer that knows the spent outputs its own signatures commit to signs
// its inputs whatever the state of the inputs that its keys don't sign.
test('An ANYONECANPAY input signs without the other inputs', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario});

      const isAllKnown = scenario.inputs.every(n => n.is_known);

      // An input can be hashed with the spent outputs its signature covers
      const isHashable = input => {
        if (!input.is_known) {
          return false;
        }

        return input.kind === 'p2wpkh' || isAllKnown ||
          !!(input.sighash & anyoneCanPay);
      };

      scenario.inputs.forEach((input, vin) => {
        const isAnyoneCanPay = !!(input.sighash & anyoneCanPay);

        // Exit early when the input commits to more than itself
        if (!input.is_known || !isAnyoneCanPay) {
          return;
        }

        const keys = signersOf(input);

        // Every input that the keys sign can be hashed by the signer
        const signs = scenario.inputs.filter(n => {
          return signersOf(n).some(key => keys.includes(key));
        });

        if (!signs.every(isHashable)) {
          return;
        }

        const signed = signPsbt({
          network,
          allowed_sighash_types: taprootSigHashes,
          psbt: built.psbt,
          signing_keys: keys.map(n => built.wifs[n]),
        });

        const [before, after] = [built.psbt, signed.psbt].map(psbt => {
          return decodePsbt({psbt}).inputs[vin];
        });

        const isSignedBefore = !!before.partial_sig ||
          !!before.taproot_key_spend_sig ||
          !!before.taproot_script_signatures;

        const isSigned = !!after.partial_sig ||
          !!after.taproot_key_spend_sig ||
          !!after.taproot_script_signatures;

        // An input that its keys can complete gets its signature
        const isCompletable = ['fresh', 'complete'].includes(input.state);

        if (isCompletable || isSignedBefore) {
          equal(isSigned, true, `Input ${vin} is signed`);
        }
      });
    },
  });

  return;
});
