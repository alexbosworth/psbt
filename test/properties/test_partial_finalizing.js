const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const isValidFinalSignature = require('./macros/final_signature_check');
const psbtOfScenario = require('./macros/psbt_of_scenario');

// BIP 174 Input Finalizer: each input is finalized on its own, when it has
// enough data to pass validation. Partial finalizing leaves every other
// input exactly as it was, whatever the state of the inputs around it.
test('Partial finalizing changes only the inputs that it finalizes', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario});

      const before = decodePsbt({psbt: built.psbt}).inputs;

      const {psbt} = finalizePsbt({is_partial: true, psbt: built.psbt});

      const after = decodePsbt({psbt}).inputs;

      after.forEach((input, vin) => {
        // An input that isn't finalized is left as it was
        if (!input.final_scriptwitness) {
          return deepEqual(input, before[vin], `Input ${vin} is unchanged`);
        }

        // Exit early when there's no taproot signature to check
        if (scenario.inputs[vin].kind === 'p2wpkh') {
          return;
        }

        // A finalized input that knows every spent output can be checked
        if (!scenario.inputs.every(n => n.is_known)) {
          return;
        }

        equal(isValidFinalSignature({
          psbt,
          vin,
          output_key: built.details[vin].output_key,
          prevouts: built.prevouts,
        }), true, `Input ${vin} is finalized with a valid signature`);
      });
    },
  });

  return;
});
