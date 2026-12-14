const {equal} = require('node:assert').strict;
const test = require('node:test');

const checkProperty = require('./macros/check_property');
const psbtOfScenario = require('./macros/psbt_of_scenario');
const {signPsbt} = require('./../../');

const allSigHashes = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const network = 'regtest';

// BIP 327 and BIP 373: a signer makes one nonce and one partial signature
// for a session, and a session with its signature needs no more rounds, so
// signing again with the same keys adds nothing
test('Signing again with the same keys changes nothing', () => {
  checkProperty({
    property: ({scenario}) => {
      const built = psbtOfScenario({scenario, is_all_known: true});

      // Sign with the keys of the inputs at even positions
      const keys = scenario.inputs
        .filter((_, vin) => !(vin % 2))
        .flatMap(n => n.participants)
        .filter((key, i, all) => all.indexOf(key) === i);

      const sign = psbt => signPsbt({
        network,
        psbt,
        allowed_sighash_types: allSigHashes,
        signing_keys: keys.map(n => built.wifs[n]),
      }).psbt;

      const once = sign(built.psbt);

      equal(sign(once), once, 'Signing twice is the same as signing once');
    },
  });

  return;
});
