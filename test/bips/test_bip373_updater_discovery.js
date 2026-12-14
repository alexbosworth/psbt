const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {decodePsbt} = require('./../../');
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

const fingerprint = ref.fingerprint(aggregate);
const network = 'regtest';
const originsOf = n => (n.bip32_derivations || []);
const pathOf = path => `m/${path.join('/')}`;
const upper = hex => hex.toUpperCase();
const wifs = keys.map(n => n.wif);

// A supplied derivation of a key derived from the aggregate key with BIP 328
const derivationOf = path => ({
  fingerprint,
  path: pathOf(path),
  public_key: derived(path).key,
});

// The final witnesses of a PSBT that every participant signed
const signedWitnesses = psbt => {
  const signed = signPsbt({psbt, network, signing_keys: wifs});

  return flows.finalWitnesses(finalizePsbt({psbt: signed.psbt}).psbt);
};

// A leaf script spend of a key, with another key as the internal key
const leafSpend = ({internal_key, key}) => {
  const script = `20${xOnlyOf(key)}ac`;
  const leafHash = ref.tapLeafHash(script);
  const output = ref.taprootOutput({internal_key, root: leafHash});

  return {
    leaf_hash: leafHash,
    output,
    leaf: {
      script,
      control_block: ref.controlBlock({internal_key, parity: output.parity}),
    },
  };
};

// BIP 371: one PSBT_IN_TAP_BIP32_DERIVATION per x-only key, whose leaf hashes
// are the leaves that involve the key; the internal key has none of its own.
// BIP 373: a key derived from the aggregate signs a key spend as the
// internal key and a script spend as the leaf key, each its own session.
test('A derived key that is internal and leaf key has one origin', () => {
  const path = [4, 5];
  const child = derived(path);
  const internalKey = xOnlyOf(child.key);
  const spend = leafSpend({internal_key: internalKey, key: child.key});
  const spends = [{value, script: spend.output.script}];

  const {psbt} = updatePsbt({
    bip32_derivations: [derivationOf(path)],
    musig2_participants: [{participant_keys: pks}],
    psbt: fundedPsbt({spends}).psbt,
    taproot_inputs: [{
      internal_key: internalKey,
      leaf_scripts: [spend.leaf],
      vin: 0,
    }],
  });

  deepEqual(originsOf(inputOf(psbt)), [{
    fingerprint,
    leaf_hashes: [spend.leaf_hash],
    path: pathOf(path),
    public_key: internalKey,
  }], 'One key origin, listing the leaf of the key');

  const sessions = musig2Sessions({psbt}).sessions;

  deepEqual(sessions.map(n => [n.leaf_hash, n.public_key]), [
    [undefined, spend.output.output_key],
    [spend.leaf_hash, internalKey],
  ], 'A key spend session and a leaf session');

  const [[signature]] = signedWitnesses(psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: spends,
    public_key: spend.output.output_key,
  }), true, 'Valid key spend signature');

  return;
});

// BIP 373 Updater: each input that involves the derived key gets the
// participants and the key origin of the derivation from the aggregate key
test('A derived key spent by two inputs is found for both', () => {
  const path = [0, 7];
  const output = ref.taprootOutput({internal_key: xOnlyOf(derived(path).key)});
  const spends = [output, output].map(n => ({value, script: n.script}));

  const {psbt} = updatePsbt({
    bip32_derivations: [derivationOf(path)],
    musig2_participants: [{participant_keys: pks}],
    psbt: fundedPsbt({spends}).psbt,
  });

  const witnesses = signedWitnesses(psbt);

  [0, 1].forEach(vin => {
    const input = inputOf(psbt, vin);

    deepEqual(input.musig2_participants, [{
      aggregate_key: aggregate,
      participant_keys: pks,
    }], 'Participants of the input');

    deepEqual(originsOf(input).map(n => n.path), [pathOf(path)], 'Origin');

    equal(flows.isValidSignature({
      psbt,
      vin,
      prevouts: spends,
      public_key: output.output_key,
      signature: witnesses[vin][0],
    }), true, 'Valid signature of the input');
  });

  return;
});

// BIP 373 Updater: outputs get participants and derivations like inputs to
// aid change detection, and BIP 371: a key origin is only for a key that is
// involved in that input or output
test('An input and output sharing an aggregate get their own origins', () => {
  const path = [1, 1];
  const change = ref.taprootOutput({internal_key: xOnlyOf(derived(path).key)});

  const funded = fundedPsbt({
    outputs: [{script: change.script, value: value - flows.fee}],
    spends: [{value, script: `5120${xOnlyOf(aggregate)}`}],
  });

  const {psbt} = updatePsbt({
    bip32_derivations: [derivationOf(path)],
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
  });

  const [input] = decodePsbt({psbt}).inputs;
  const [output] = decodePsbt({psbt}).outputs;

  deepEqual(input.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }], 'The input spends the aggregate key');

  deepEqual(originsOf(input), [], 'The change key is not in the input');

  deepEqual(output.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }], 'The output pays to a key derived from the aggregate key');

  equal(output.taproot_internal_key, xOnlyOf(derived(path).key), 'Internal');

  deepEqual(originsOf(output).map(n => n.path), [pathOf(path)], 'Origin');

  return;
});

// BIP 371: leaf hashes of a key origin are the leaves of that input that
// involve the key, so a derived key that is a leaf key in one input and the
// internal key in another has leaf hashes only in the first
test('A derived key as leaf key and internal key of two inputs', () => {
  const path = [2, 2];
  const child = derived(path);
  const other = ref.keyPair('other internal key').public_key;
  const spend = leafSpend({internal_key: xOnlyOf(other), key: child.key});
  const keySpend = ref.taprootOutput({internal_key: xOnlyOf(child.key)});

  const spends = [
    {value, script: spend.output.script},
    {value, script: keySpend.script},
  ];

  const {psbt} = updatePsbt({
    bip32_derivations: [derivationOf(path)],
    musig2_participants: [{participant_keys: pks}],
    psbt: fundedPsbt({spends}).psbt,
    taproot_inputs: [{leaf_scripts: [spend.leaf], vin: 0}],
  });

  const leafHashesOf = vin => originsOf(inputOf(psbt, vin)).map(n => {
    return [n.path, n.leaf_hashes];
  });

  deepEqual(leafHashesOf(0), [[pathOf(path), [spend.leaf_hash]]], 'Leaf');
  deepEqual(leafHashesOf(1), [[pathOf(path), []]], 'Internal key');

  const witnesses = signedWitnesses(psbt);

  equal(flows.isValidSignature({
    psbt,
    leaf_hash: spend.leaf_hash,
    prevouts: spends,
    public_key: xOnlyOf(child.key),
    signature: witnesses[0][0],
  }), true, 'Valid script spend signature');

  equal(flows.isValidSignature({
    psbt,
    prevouts: spends,
    public_key: keySpend.output_key,
    signature: witnesses[1][0],
    vin: 1,
  }), true, 'Valid key spend signature');

  return;
});

// BIP 373 Updater: with derivation information of the participant keys, a
// PSBT_IN_TAP_BIP32_DERIVATION is added for each participant key, next to
// the origin of the key derived from the aggregate key
test('Participant origins are added next to a derived key origin', () => {
  const path = [3, 3];
  const output = ref.taprootOutput({internal_key: xOnlyOf(derived(path).key)});
  const spends = [{value, script: output.script}];

  const participants = pks.map((public_key, i) => ({
    public_key,
    fingerprint: `0000000${i}`,
    path: `m/86'/0'/${i}'`,
  }));

  const {psbt} = updatePsbt({
    bip32_derivations: [derivationOf(path), ...participants],
    musig2_participants: [{participant_keys: pks}],
    psbt: fundedPsbt({spends}).psbt,
  });

  const expected = [
    {fingerprint, path: pathOf(path), public_key: xOnlyOf(derived(path).key)},
    ...participants.map(n => ({...n, public_key: xOnlyOf(n.public_key)})),
  ];

  deepEqual(
    originsOf(inputOf(psbt)).map(({leaf_hashes, ...n}) => n),
    expected.sort((a, b) => a.public_key < b.public_key ? -1 : 1),
    'Origins of the derived key and of each participant key'
  );

  return;
});

// BIP 32 and BIP 174 fingerprints and keys are bytes, so a derived leaf key
// is found whichever case its hex is given in
test('A derived leaf key is found when hex is given in upper case', () => {
  const path = [7];
  const other = ref.keyPair('other internal key').public_key;
  const spend = leafSpend({
    internal_key: xOnlyOf(other),
    key: derived(path).key,
  });

  const {psbt} = fundedPsbt({spends: [{value, script: spend.output.script}]});

  const [lower, upperCase] = [n => n, upper].map(cased => updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: cased(fingerprint),
      path: pathOf(path),
      public_key: cased(derived(path).key),
    }],
    musig2_participants: [{participant_keys: pks.map(cased)}],
    taproot_inputs: [{leaf_scripts: [spend.leaf], vin: 0}],
  }).psbt);

  equal(!!inputOf(lower).musig2_participants, true, 'Leaf key is found');
  equal(upperCase, lower, 'Upper case hex gives the same PSBT');

  return;
});

// BIP 373 Updater: outputs get participants like inputs, and hex case does
// not change the keys
test('A derived change key is found when hex is given in upper case', () => {
  const path = [1, 9];
  const change = ref.taprootOutput({internal_key: xOnlyOf(derived(path).key)});

  const funded = fundedPsbt({
    outputs: [{script: change.script, value: value - flows.fee}],
    spends: [{value, script: flows.changeScript}],
  });

  const [lower, upperCase] = [n => n, upper].map(cased => updatePsbt({
    bip32_derivations: [{
      fingerprint: cased(fingerprint),
      path: pathOf(path),
      public_key: cased(derived(path).key),
    }],
    musig2_participants: [{participant_keys: pks.map(cased)}],
    psbt: funded.psbt,
  }).psbt);

  const [output] = decodePsbt({psbt: lower}).outputs;

  equal(!!output.musig2_participants, true, 'Change key is found');
  equal(upperCase, lower, 'Upper case hex gives the same PSBT');

  return;
});
