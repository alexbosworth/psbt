const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {combinePsbts} = require('./../../');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');

const {aggregate} = scenarios;
const {fundedPsbt} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {pks} = scenarios;
const {value} = scenarios;
const {xOnlyOf} = scenarios;

const bufferAsHex = buffer => buffer.toString('hex');
const fingerprint = ref.fingerprint(aggregate);
const network = 'regtest';
const pathOf = path => `m/${path.join('/')}`;
const plain = tweaks => tweaks.map(tweak => ({tweak, is_xonly: false}));
const wifs = keys.map(n => n.wif);

// BIP 174 PSBT_GLOBAL_XPUB: <0x01> <78 byte xpub> = <fingerprint> <path>
const globalXpub = ({chain_code, key}) => ({
  type: `01${bufferAsHex(ref.xpub({chain_code, key}))}`,
  value: ref.fingerprint(key),
});

// A spend of an internal key derived from an aggregate key with a chain code
const derivedSpend = ({chain_code, parent, path}) => {
  const child = ref.derive({
    chain_code,
    path,
    public_key: parent || aggregate,
  });
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const spends = [{value, script: output.script}];

  return {
    child,
    output,
    spends,
    derivation: {
      fingerprint: ref.fingerprint(parent || aggregate),
      path: pathOf(path),
      public_key: child.key,
    },
    psbt: fundedPsbt({spends}).psbt,
  };
};

// Sign with every participant, finalize, and check the key spend signature
const isSignedValid = ({output, psbt, spends}) => {
  const signed = signPsbt({psbt, network, signing_keys: wifs});
  const finalized = finalizePsbt({psbt: signed.psbt});
  const [[signature]] = flows.finalWitnesses(finalized.psbt);

  return flows.isValidSignature({
    psbt,
    signature,
    prevouts: spends,
    public_key: output.output_key,
  });
};

// BIP 373 Updater: BIP 328 is assumed unless a PSBT_GLOBAL_XPUB gives the
// synthetic xpub of the aggregate key, so an xpub of another key changes
// nothing about the derivation from the aggregate key
test('A global xpub of another key keeps BIP 328 derivation', () => {
  const spend = derivedSpend({chain_code: ref.musig2ChainCode, path: [1, 2]});
  const other = ref.keyPair('unrelated xpub').public_key;

  const {psbt} = updatePsbt({
    additional_attributes: [
      globalXpub({chain_code: '33'.repeat(32), key: other}),
    ],
    bip32_derivations: [spend.derivation],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  deepEqual(inputOf(psbt).musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }], 'Participants are found with the BIP 328 chain code');

  equal(isSignedValid({...spend, psbt}), true, 'Valid BIP 340 signature');

  return;
});

// BIP 373 Updater: BIP 328 derivation is assumed only if there is no
// PSBT_GLOBAL_XPUB of the aggregate key. With one, its chain code is used,
// so a key derived with the BIP 328 chain code is not a child of the xpub.
test('A global xpub of the aggregate replaces the BIP 328 chain code', () => {
  const spend = derivedSpend({chain_code: ref.musig2ChainCode, path: [1, 2]});

  const {psbt} = updatePsbt({
    additional_attributes: [
      globalXpub({chain_code: '33'.repeat(32), key: aggregate}),
    ],
    bip32_derivations: [spend.derivation],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  equal(inputOf(psbt).musig2_participants, undefined, 'Not the xpub child');

  return;
});

// BIP 32 public keys include their evenness byte (BIP 373 rationale), so an
// xpub of the other point with the same x coordinate is another key
test('A global xpub of the negated aggregate key is another key', () => {
  const spend = derivedSpend({chain_code: ref.musig2ChainCode, path: [1, 2]});
  const prefix = aggregate.startsWith('02') ? '03' : '02';
  const negated = `${prefix}${xOnlyOf(aggregate)}`;

  const {psbt} = updatePsbt({
    additional_attributes: [
      globalXpub({chain_code: '77'.repeat(32), key: negated}),
    ],
    bip32_derivations: [spend.derivation],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  equal(!!inputOf(psbt).musig2_participants, true, 'BIP 328 still applies');

  return;
});

// BIP 328: there is no aggregate private key, so only unhardened derivation
// from the aggregate key is possible, whatever chain code is used
test('A hardened path is not derived with a global xpub chain code', () => {
  const chainCode = '44'.repeat(32);
  const spend = derivedSpend({chain_code: chainCode, path: [3]});

  const {psbt} = updatePsbt({
    additional_attributes: [
      globalXpub({chain_code: chainCode, key: aggregate}),
    ],
    bip32_derivations: [{...spend.derivation, path: "m/3'"}],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  equal(inputOf(psbt).musig2_participants, undefined, 'No hardened child');

  return;
});

// BIP 328: signers use the I_L of each CKDpub step as plain tweaks, and
// BIP 373: the derivation is from the global xpub of the aggregate key.
// BIP 373 Finalizer: partial signatures made by other software with those
// tweaks aggregate into a valid BIP 340 signature.
test('Sessions and the finalizer use the global xpub chain code', () => {
  const chainCode = '44'.repeat(32);
  const spend = derivedSpend({chain_code: chainCode, path: [3, 9]});

  const {psbt} = updatePsbt({
    additional_attributes: [
      globalXpub({chain_code: chainCode, key: aggregate}),
    ],
    bip32_derivations: [spend.derivation],
    musig2_participants: [{participant_keys: pks}],
    psbt: spend.psbt,
  });

  const [session] = musig2Sessions({psbt}).sessions;

  // BIP 328 tweaks, then the BIP 341 taproot tweak of the internal key
  const tweaks = [
    ...plain(spend.child.tweaks),
    {is_xonly: true, tweak: spend.output.tweak},
  ];

  deepEqual(session.tweaks, tweaks, 'Tweaks of the global xpub chain code');

  equal(session.message, ref.sigHash({
    hash_type: 0,
    prevouts: spend.spends,
    transaction: decodePsbt({psbt}).unsigned_transaction,
    vin: 0,
  }), 'BIP 341 message');

  const rounds = flows.externalNonces({
    aggregate_key: session.aggregate_key,
    signers: keys,
  });

  const partials = flows.externalPartials({
    rounds,
    nonces: rounds.map(n => n.secret),
    tweaks,
    aggregate_key: session.aggregate_key,
    keys: pks,
    message: session.message,
  });

  const signed = updatePsbt({
    psbt,
    musig2_partial_signatures: partials,
    musig2_public_nonces: rounds.map(n => n.update),
  });

  const finalized = finalizePsbt({psbt: signed.psbt});
  const [[signature]] = flows.finalWitnesses(finalized.psbt);

  equal(flows.isValidSignature({
    psbt,
    signature,
    prevouts: spend.spends,
    public_key: spend.output.output_key,
  }), true, 'Valid BIP 340 signature');

  return;
});

// BIP 174 Combiner: the result has every key-value pair of each PSBT, and a
// global xpub is keyed by the xpub, so xpubs with different chain codes are
// different pairs. BIP 373: the xpub that derives the key origin is used.
test('Combining copies with different global xpubs keeps both', () => {
  const chainCode = '55'.repeat(32);
  const spend = derivedSpend({chain_code: chainCode, path: [2]});

  // Other software added participants and the key origin
  const {psbt} = updatePsbt({
    additional_attributes: [
      {type: `1a${aggregate}`, value: pks.join(''), vin: 0},
    ],
    bip32_derivations: [spend.derivation],
    psbt: spend.psbt,
  });

  const copies = [chainCode, '66'.repeat(32)].map(chain_code => {
    return updatePsbt({
      psbt,
      additional_attributes: [globalXpub({chain_code, key: aggregate})],
    }).psbt;
  });

  // The copy with the xpub that derives the key is not the first copy
  const combined = combinePsbts({psbts: [...copies].reverse()});

  const xpubs = decodePsbt({psbt: combined.psbt}).unrecognized_attributes
    .filter(n => n.type.startsWith('01'));

  equal(xpubs.length, copies.length, 'Both global xpubs are kept');

  equal(isSignedValid({
    output: spend.output,
    psbt: combined.psbt,
    spends: spend.spends,
  }), true, 'Valid BIP 340 signature');

  return;
});

// BIP 373 Updater: a global xpub is for its own aggregate key, so another
// aggregate key in the same input still derives with the BIP 328 chain code
test('A global xpub only gives the chain code of its own aggregate', () => {
  const other = scenarios.setOf([51, 52]);
  const chainCode = 'cd'.repeat(32);

  // The internal key is derived from the aggregate with the xpub chain code
  const internal = ref.derive({
    chain_code: chainCode,
    path: [1],
    public_key: aggregate,
  });

  // The leaf key is derived from the other aggregate with BIP 328
  const leafKey = ref.derive({
    chain_code: ref.musig2ChainCode,
    path: [2],
    public_key: other.aggregate,
  });

  const script = `20${xOnlyOf(leafKey.key)}ac`;
  const leafHash = ref.tapLeafHash(script);

  const output = ref.taprootOutput({
    internal_key: xOnlyOf(internal.key),
    root: leafHash,
  });

  const spends = [{value, script: output.script}];

  const {psbt} = updatePsbt({
    additional_attributes: [
      globalXpub({chain_code: chainCode, key: aggregate}),
    ],
    bip32_derivations: [
      {fingerprint, path: 'm/1', public_key: internal.key},
      {
        fingerprint: ref.fingerprint(other.aggregate),
        path: 'm/2',
        public_key: leafKey.key,
      },
    ],
    musig2_participants: [
      {participant_keys: pks},
      {participant_keys: other.pks},
    ],
    psbt: fundedPsbt({spends}).psbt,
    taproot_inputs: [{
      internal_key: xOnlyOf(internal.key),
      leaf_scripts: [{
        script,
        control_block: ref.controlBlock({
          internal_key: xOnlyOf(internal.key),
          parity: output.parity,
        }),
      }],
      vin: 0,
    }],
  });

  const sessions = musig2Sessions({psbt}).sessions;

  deepEqual(
    sessions.map(n => n.leaf_hash),
    [undefined, leafHash],
    'A key spend session and a leaf session'
  );

  // The other participants sign their leaf
  const leafSigned = signPsbt({
    psbt,
    network,
    signing_keys: other.keys.map(n => n.wif),
  });

  const [scriptSig] = inputOf(leafSigned.psbt).taproot_script_signatures;

  equal(flows.isValidSignature({
    psbt,
    leaf_hash: leafHash,
    prevouts: spends,
    public_key: xOnlyOf(leafKey.key),
    signature: scriptSig.signature,
  }), true, 'Valid leaf signature with BIP 328 tweaks');

  equal(isSignedValid({output, psbt, spends}), true, 'Valid key spend');

  return;
});
