const {equal} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const {combinePsbts} = require('./../../');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const isValidFinalSignature = require('./macros/final_signature_check');
const psbtOfScenario = require('./macros/psbt_of_scenario');
const {signersOf} = require('./macros/scenario');
const {signPsbt} = require('./../../');

const allSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const network = 'regtest';

// The inputs that partial finalizing finalizes in a PSBT
const finalInputs = psbt => {
  const finalized = finalizePsbt({psbt, is_partial: true}).psbt;

  return {
    psbt: finalized,
    vins: decodePsbt({psbt: finalized}).inputs
      .map((n, vin) => !!n.final_scriptwitness ? vin : null)
      .filter(n => n !== null),
  };
};

// BIP 174 Combiner: combining doesn't depend on the order of the PSBTs when
// their fields don't conflict. When the same key signs two copies, their
// fields conflict and the Combiner can pick either one, but a MuSig2 nonce
// and partial signature picked from different copies would never verify,
// so whatever order, the combined PSBT still finalizes what a copy could.
test('Combining signed copies works in any order', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario, is_all_known: true});

      // Each copy is signed by the keys that sign one input
      const keys = scenario.inputs.map(signersOf);

      const copies = keys.map(signingKeys => signPsbt({
        network,
        allowed_sighash_types: allSigHashes,
        psbt: built.psbt,
        signing_keys: signingKeys.map(n => built.wifs[n]),
      }).psbt);

      const combined = combinePsbts({psbts: copies}).psbt;
      const reversed = combinePsbts({psbts: copies.slice().reverse()}).psbt;

      const isShared = keys.some((list, i) => list.some(key => {
        return keys.some((other, j) => j !== i && other.includes(key));
      }));

      // Copies signed by different keys don't conflict
      if (!isShared) {
        return equal(reversed, combined, 'Combining is the same any order');
      }

      // Every input that a copy finalizes, the combination finalizes too
      const expected = new Set(copies.flatMap(n => finalInputs(n).vins));

      [combined, reversed].forEach(psbt => {
        const finalized = finalInputs(psbt);

        expected.forEach(vin => {
          equal(finalized.vins.includes(vin), true, `Input ${vin} finalizes`);

          // Exit early when there's no taproot signature to check
          if (scenario.inputs[vin].kind === 'p2wpkh') {
            return;
          }

          equal(isValidFinalSignature({
            vin,
            output_key: built.details[vin].output_key,
            prevouts: built.prevouts,
            psbt: finalized.psbt,
          }), true, `Input ${vin} is finalized with a valid signature`);
        });
      });
    },
  });

  return;
});
