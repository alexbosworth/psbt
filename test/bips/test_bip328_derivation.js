const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {finalizePsbt} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');
const vectors = require('./../fixtures/bip328_vectors');

const {aggregate} = scenarios;
const {fundedPsbt} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {pks} = scenarios;
const {value} = scenarios;
const {xOnlyOf} = scenarios;

const pathOf = path => `m/${path.join('/')}`;

// A PSBT spending an internal key derived from an aggregate key
const derivedSpend = ({chain_code, path, participant_keys}) => {
  const parent = ref.keyAgg(participant_keys.map(n => n.toLowerCase()))
    .point.toString('hex');

  const child = ref.derive({
    path,
    chain_code: chain_code || ref.musig2ChainCode,
    public_key: parent,
  });

  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const spends = [{value, script: output.script}];

  return {child, output, parent, spends, psbt: fundedPsbt({spends}).psbt};
};

// Sign with every participant and get the final witness
const signedWitness = psbt => {
  const signed = signPsbt({
    psbt,
    network: 'regtest',
    signing_keys: keys.map(n => n.wif),
  });

  return flows.finalWitnesses(finalizePsbt(signed).psbt)[0];
};

vectors.forEach(vector => {
  // BIP 328: synthetic xpub uses the fixed chain code, then unhardened CKDpub
  test(`BIP 328 child keys of ${vector.aggregate_pubkey} are found`, () => {
    [[0, 0], [0, 1], [1, 5], [3]].forEach(path => {
      const spend = derivedSpend({path, participant_keys: vector.keys});

      equal(spend.parent, vector.aggregate_pubkey, 'Vector aggregate key');

      // BIP 328 vector keys are given in upper case hex
      const {psbt} = updatePsbt({
        bip32_derivations: [{
          fingerprint: ref.fingerprint(spend.parent),
          path: pathOf(path),
          public_key: spend.child.key,
        }],
        musig2_participants: [{participant_keys: vector.keys}],
        psbt: spend.psbt,
      });

      deepEqual(inputOf(psbt).musig2_participants, [{
        aggregate_key: vector.aggregate_pubkey,
        participant_keys: vector.keys.map(n => n.toLowerCase()),
      }], `Participants found for ${pathOf(path)}`);
    });

    return;
  });
});

// BIP 328: I_L of each CKDpub step is a plain tweak; both key parities
test('Derived keys of either parity sign with their BIP 32 tweaks', () => {
  const paths = [[0, 0], [0, 1], [0, 2], [0, 3], [0, 4], [0, 5]];

  const parities = paths.map(path => {
    const spend = derivedSpend({path, participant_keys: pks});

    const {psbt} = updatePsbt({
      bip32_derivations: [{
        fingerprint: ref.fingerprint(aggregate),
        path: pathOf(path),
        public_key: spend.child.key,
      }],
      musig2_participants: [{participant_keys: pks}],
      psbt: spend.psbt,
    });

    const [signature] = signedWitness(psbt);

    equal(flows.isValidSignature({
      psbt,
      signature,
      prevouts: spend.spends,
      public_key: spend.output.output_key,
    }), true, `Valid signature for ${pathOf(path)}`);

    return `${spend.child.key.slice(0, 2)}:${spend.output.parity}`;
  });

  equal(new Set(parities).size > 1, true, 'Paths have different parities');

  return;
});

// BIP 371: taproot key origins have x only keys, so a derived key can be
// given by its x only key, whatever the parity of its y
test('Derived keys given as x only keys sign', () => {
  [[0, 0], [0, 1], [0, 2], [0, 3]].forEach(path => {
    const spend = derivedSpend({path, participant_keys: pks});

    const {psbt} = updatePsbt({
      bip32_derivations: [{
        fingerprint: ref.fingerprint(aggregate),
        path: pathOf(path),
        public_key: xOnlyOf(spend.child.key),
      }],
      musig2_participants: [{participant_keys: pks}],
      psbt: spend.psbt,
    });

    const [signature] = signedWitness(psbt);

    equal(flows.isValidSignature({
      psbt,
      signature,
      prevouts: spend.spends,
      public_key: spend.output.output_key,
    }), true, `Valid signature for ${pathOf(path)}`);
  });

  return;
});

// BIP 328: derivation can be several unhardened steps deep
test('A key derived five steps from the aggregate key signs', () => {
  const path = [1, 2, 3, 4, 5];
  const spend = derivedSpend({path, participant_keys: pks});

  const {psbt} = updatePsbt({
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: pathOf(path),
      public_key: spend.child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  const [signature] = signedWitness(psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: spend.spends,
    public_key: spend.output.output_key,
  }), true, 'Valid signature');

  return;
});

// BIP 328: only unhardened derivation from the aggregate key is possible
test('A hardened path from the aggregate key is not used', () => {
  const spend = derivedSpend({path: [0], participant_keys: pks});

  const {psbt} = updatePsbt({
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: "m/0'",
      public_key: spend.child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  equal(inputOf(psbt).musig2_participants, undefined, 'No participants');

  return;
});

// A spend of a key derived from the aggregate key with another chain code,
// with a PSBT_GLOBAL_XPUB giving that chain code for the aggregate key
const globalXpubSpend = () => {
  const chainCode = '42'.repeat(32);
  const path = [1, 2];

  const spend = derivedSpend({
    path,
    chain_code: chainCode,
    participant_keys: pks,
  });

  // BIP 174 PSBT_GLOBAL_XPUB: <0x01> <78 byte xpub> = <fingerprint> <path>
  const xpub = ref.xpub({chain_code: chainCode, key: aggregate});

  return {
    ...spend,
    derivation: {
      fingerprint: ref.fingerprint(aggregate),
      path: pathOf(path),
      public_key: spend.child.key,
    },
    global_xpub: {
      type: `01${xpub.toString('hex')}`,
      value: ref.fingerprint(aggregate),
    },
  };
};

// BIP 373 Updater: BIP 328 is assumed only if no PSBT_GLOBAL_XPUB gives
// the synthetic xpub of the aggregate key
test('Updater uses the chain code of a global xpub of the aggregate', () => {
  const spend = globalXpubSpend();

  const {psbt} = updatePsbt({
    additional_attributes: [spend.global_xpub],
    bip32_derivations: [spend.derivation],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  deepEqual(inputOf(psbt).musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }], 'Participants found with the chain code of the global xpub');

  return;
});

// BIP 373 Signer: tweaks are from the derivation that the PSBT describes,
// which is the global xpub of the aggregate key when there is one
test('Signer uses the chain code of a global xpub of the aggregate', () => {
  const spend = globalXpubSpend();

  // A PSBT made by other software with every field already present
  const {psbt} = updatePsbt({
    additional_attributes: [
      spend.global_xpub,
      {type: `1a${aggregate}`, value: pks.join(''), vin: 0},
    ],
    bip32_derivations: [spend.derivation],
    psbt: spend.psbt,
  });

  const [signature] = signedWitness(psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: spend.spends,
    public_key: spend.output.output_key,
  }), true, 'Valid signature with the tweaks of the global xpub');

  return;
});
