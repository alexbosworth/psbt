const {deepEqual} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const {decodePsbt} = require('./../../');
const psbtOfScenario = require('./macros/psbt_of_scenario');
const {signPsbt} = require('./../../');

const allSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const network = 'regtest';

// BIP 373: nonces and partial signatures are rounds toward an aggregated
// signature, so a session that has its signature already gets no more
// rounds, whatever keys sign the PSBT
test('A session with its signature gets no more MuSig2 rounds', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario, is_all_known: true});

      const signed = signPsbt({
        network,
        allowed_sighash_types: allSigHashes,
        psbt: built.psbt,
        signing_keys: built.wifs,
      });

      const [before, after] = [built.psbt, signed.psbt].map(psbt => {
        return decodePsbt({psbt}).inputs;
      });

      scenario.inputs.forEach((input, vin) => {
        const isSigned = ['bare', 'signed'].includes(input.state);

        // Exit early when the input's sessions don't have signatures yet
        if (!isSigned || !input.kind.startsWith('musig')) {
          return;
        }

        const roundsOf = n => ({
          nonces: n.musig2_public_nonces,
          partials: n.musig2_partial_signatures,
        });

        deepEqual(
          roundsOf(after[vin]),
          roundsOf(before[vin]),
          `Input ${vin} gets no more rounds`
        );
      });
    },
  });

  return;
});
