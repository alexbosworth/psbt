const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');

const {fundedPsbt} = flows;
const {inputOf} = flows;
const value = 100000;
const xOnlyOf = key => key.slice(2);

// Keys of the BIP 390 test vectors, where the WIF KwDiBf89... is the
// private key of 02f9308a...
const keyF930 = '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
const keyDff1 = '03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659';
const key3590 = '023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66';
const xpubA = 'xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL';
const xpubB = 'xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y';

// BIP 390: keys are sorted with KeySort prior to aggregation
const sortedAggregate = keys => {
  const sorted = ref.keySort(keys);

  return {key: ref.keyAgg(sorted).point.toString('hex'), sorted};
};

const xpubKeys = [xpubA, xpubB].map(n => ref.parseXpub(n).key);

// Children of musig(xpubA,xpubB)/0/* as BIP 328 describes
const rangedChild = index => {
  const {key, sorted} = sortedAggregate(xpubKeys);

  const child = ref.derive({
    chain_code: ref.musig2ChainCode,
    path: [0, index],
    public_key: key,
  });

  return {
    sorted,
    aggregate: key,
    derivation: {
      fingerprint: ref.fingerprint(key),
      path: `m/0/${index}`,
      public_key: child.key,
    },
    key: child.key,
  };
};

// BIP 390 test vector: rawtr(musig(KEY, KEY, KEY))
test('BIP 390 rawtr(musig()) output gets its sorted participants', () => {
  const {key, sorted} = sortedAggregate([keyF930, keyDff1, key3590]);
  const script = `5120${xOnlyOf(key)}`;

  equal(script, '5120789d937bade6673538f3e28d8368dda4d0512f94da44cf477a505716d26a1575');

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: sorted}],
    psbt: fundedPsbt({spends: [{script, value}]}).psbt,
  });

  // BIP 373: if sorting was done, then the keys must be in sorted order
  deepEqual(inputOf(psbt).musig2_participants, [{
    aggregate_key: key,
    participant_keys: sorted,
  }]);

  return;
});

// BIP 390 test vector: tr(musig(KEY, KEY, KEY))
test('BIP 390 tr(musig()) output gets its sorted participants', () => {
  const {key, sorted} = sortedAggregate([keyF930, keyDff1, key3590]);
  const {script} = ref.taprootOutput({internal_key: xOnlyOf(key)});

  equal(script, '512079e6c3e628c9bfbce91de6b7fb28e2aec7713d377cf260ab599dcbc40e542312');

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: sorted}],
    psbt: fundedPsbt({spends: [{script, value}]}).psbt,
  });

  deepEqual(inputOf(psbt).musig2_participants, [{
    aggregate_key: key,
    participant_keys: sorted,
  }]);

  return;
});

// BIP 390 test vector: rawtr(musig(xpub, xpub)/0/*)
test('BIP 390 ranged rawtr(musig()/0/*) outputs get participants', () => {
  const scripts = [
    '51209508c08832f3bb9d5e8baf8cb5cfa3669902e2f2da19acea63ff47b93faa9bfc',
    '51205ca1102663025a83dd9b5dbc214762c5a6309af00d48167d2d6483808525a298',
    '51207dbed1b89c338df6a1ae137f133a19cae6e03d481196ee6f1a5c7d1aeb56b166',
  ];

  scripts.forEach((expected, index) => {
    const child = rangedChild(index);
    const script = `5120${xOnlyOf(child.key)}`;

    equal(script, expected, `Vector script ${index}`);

    const {psbt} = updatePsbt({
      bip32_derivations: [child.derivation],
      musig2_participants: [{participant_keys: child.sorted}],
      psbt: fundedPsbt({spends: [{script, value}]}).psbt,
    });

    deepEqual(inputOf(psbt).musig2_participants, [{
      aggregate_key: child.aggregate,
      participant_keys: child.sorted,
    }], `Participants of child ${index}`);
  });

  return;
});

// BIP 390 test vector: tr(musig(xpub, xpub)/0/*, pk(KEY))
test('BIP 390 ranged tr(musig()/0/*, pk()) inputs get participants', () => {
  const scripts = [
    '51201d377b637b5c73f670f5c8a96a2c0bb0d1a682a1fca6aba91fe673501a189782',
    '51208950c83b117a6c208d5205ffefcf75b187b32512eb7f0d8577db8d9102833036',
    '5120a49a477c61df73691b77fcd563a80a15ea67bb9c75470310ce5c0f25918db60d',
  ];

  const leafScript = `20${xOnlyOf(keyF930)}ac`;

  scripts.forEach((expected, index) => {
    const child = rangedChild(index);
    const internalKey = xOnlyOf(child.key);
    const root = ref.tapLeafHash(leafScript);
    const output = ref.taprootOutput({root, internal_key: internalKey});

    equal(output.script, expected, `Vector script ${index}`);

    const {psbt} = updatePsbt({
      bip32_derivations: [child.derivation],
      musig2_participants: [{participant_keys: child.sorted}],
      psbt: fundedPsbt({spends: [{value, script: output.script}]}).psbt,
      taproot_inputs: [{
        internal_key: internalKey,
        leaf_scripts: [{
          control_block: ref.controlBlock({
            internal_key: internalKey,
            parity: output.parity,
          }),
          script: leafScript,
        }],
        vin: 0,
      }],
    });

    deepEqual(inputOf(psbt).musig2_participants, [{
      aggregate_key: child.aggregate,
      participant_keys: child.sorted,
    }], `Participants of child ${index}`);
  });

  return;
});

// BIP 390 test vector: tr(KEY, pk(musig(xpub, xpub)/0/*))
test('BIP 390 ranged tr(KEY, pk(musig()/0/*)) inputs get participants', () => {
  const scripts = [
    '512068983d461174afc90c26f3b2821d8a9ced9534586a756763b68371a404635cc8',
    '5120368e2d864115181bdc8bb5dc8684be8d0760d5c33315570d71a21afce4afd43e',
    '512097a1e6270b33ad85744677418bae5f59ea9136027223bc6e282c47c167b471d5',
  ];

  scripts.forEach((expected, index) => {
    const child = rangedChild(index);
    const leafScript = `20${xOnlyOf(child.key)}ac`;
    const root = ref.tapLeafHash(leafScript);
    const output = ref.taprootOutput({root, internal_key: xOnlyOf(keyF930)});

    equal(output.script, expected, `Vector script ${index}`);

    const {psbt} = updatePsbt({
      bip32_derivations: [child.derivation],
      musig2_participants: [{participant_keys: child.sorted}],
      psbt: fundedPsbt({spends: [{value, script: output.script}]}).psbt,
      taproot_inputs: [{
        leaf_scripts: [{
          control_block: ref.controlBlock({
            internal_key: xOnlyOf(keyF930),
            parity: output.parity,
          }),
          script: leafScript,
        }],
        vin: 0,
      }],
    });

    deepEqual(inputOf(psbt).musig2_participants, [{
      aggregate_key: child.aggregate,
      participant_keys: child.sorted,
    }], `Participants of child ${index}`);
  });

  return;
});
