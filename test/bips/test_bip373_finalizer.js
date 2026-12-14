const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodePsbt} = require('./../../');

const {finalizePsbt} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');
const vectors = require('./../fixtures/bip373_psbts');

const {externalNonces} = flows;
const {externalPartials} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {messageOf} = scenarios;
const {pks} = scenarios;
const {scenario} = scenarios;

// A scenario with nonces and partial signatures from other software
const externallySigned = (kind, args = {}) => {
  const spend = scenario(kind, {sighash: args.sighash});

  const rounds = externalNonces({
    aggregate_key: spend.aggregate_key,
    leaf_hash: spend.leaf_hash,
    signers: keys,
  });

  const nonces = rounds.map(n => n.update);

  const partials = externalPartials({
    nonces,
    rounds,
    aggregate_key: spend.aggregate_key,
    keys: pks,
    leaf_hash: spend.leaf_hash,
    message: messageOf({...spend, hash_type: args.hash_type}),
    tweaks: spend.tweaks,
  });

  return {nonces, partials, spend};
};

// A PSBT with nonces and partial signatures added
const withFields = ({nonces, partials, spend}) => updatePsbt({
  musig2_partial_signatures: partials,
  musig2_public_nonces: nonces,
  psbt: spend.psbt,
}).psbt;

// Finalizing either fails or leaves the input without final scripts
const checkNotFinalized = psbt => {
  throws(() => finalizePsbt({psbt}), 'Finalizing fails');

  let partial;

  // A PSBT can also be rejected as a whole
  try {
    partial = finalizePsbt({psbt, is_partial: true}).psbt;
  } catch (err) {
    return;
  }

  equal(inputOf(partial).final_scriptwitness, undefined, 'Not finalized');

  return;
};

scenarios.kinds.forEach(kind => {
  // BIP 373 Finalizer: a finalizer may perform PartialSigAgg
  test(`Finalizer aggregates partial signatures for the ${kind}`, () => {
    const signed = externallySigned(kind);
    const psbt = withFields(signed);

    const [witness] = flows.finalWitnesses(finalizePsbt({psbt}).psbt);

    equal(flows.isValidSignature({
      psbt,
      leaf_hash: signed.spend.leaf_hash,
      prevouts: signed.spend.prevouts,
      public_key: signed.spend.signing_key,
      signature: witness[0],
    }), true, 'Aggregated signature is valid');

    return;
  });
});

// BIP 373 Finalizer: PartialSigAgg needs every partial signature
test('An input missing a partial signature is not finalized', () => {
  const signed = externallySigned('internal key');

  return checkNotFinalized(withFields({
    ...signed,
    partials: signed.partials.slice(1),
  }));
});

// BIP 327 PartialSigAgg: needs the nonce of every participant
test('An input missing a public nonce is not finalized', () => {
  const signed = externallySigned('internal key');

  return checkNotFinalized(withFields({
    ...signed,
    nonces: signed.nonces.slice(1),
  }));
});

// BIP 327 PartialSigVerify: a bad partial signature is not aggregated
test('An input with a bad partial signature is not finalized', () => {
  const signed = externallySigned('derived internal key');
  const [first, ...rest] = signed.partials;

  return checkNotFinalized(withFields({
    ...signed,
    partials: [{...first, partial_signature: '07'.repeat(32)}, ...rest],
  }));
});

// BIP 327: a partial signature that is not less than n is invalid
test('A partial signature that is not below the curve order fails', () => {
  const signed = externallySigned('leaf key');
  const [first, ...rest] = signed.partials;
  const overflow = (ref.n + 1n).toString(16);

  return checkNotFinalized(withFields({
    ...signed,
    partials: [{...first, partial_signature: overflow}, ...rest],
  }));
});

// BIP 327 NonceAgg: a public nonce that is not two points is invalid
test('A public nonce that is not on the curve fails finalizing', () => {
  const signed = externallySigned('internal key');
  const [first, ...rest] = signed.nonces;

  // 02 followed by an x value with no point on the curve
  const bad = `02${'00'.repeat(31)}05${first.public_nonce.slice(66)}`;

  return checkNotFinalized(withFields({
    ...signed,
    nonces: [{...first, public_nonce: bad}, ...rest],
  }));
});

// BIP 174 Input Finalizer: clear all other data except UTXO and unknowns
test('Finalizing clears the MuSig2 fields of the input', () => {
  const psbt = withFields(externallySigned('derived internal key'));
  const unknown = {type: 'fc05746573747301', value: 'beef', vin: 0};

  const {psbt: final} = finalizePsbt({
    psbt: updatePsbt({psbt, additional_attributes: [unknown]}).psbt,
  });

  const input = inputOf(final);

  deepEqual(
    Object.keys(input).filter(n => n !== 'unrecognized_attributes').sort(),
    ['final_scriptwitness', 'witness_utxo'],
    'Only the UTXO, final witness and unknown fields are kept'
  );

  return;
});

// BIP 373 Finalizer: a signature already aggregated is a BIP 340 signature
test('A key spend signature from the final signer is finalized', () => {
  const spend = scenario('internal key');

  const signed = signPsbt({
    network: 'regtest',
    psbt: spend.psbt,
    signing_keys: keys.map(n => n.wif),
  });

  const [witness] = flows.finalWitnesses(finalizePsbt(signed).psbt);

  equal(flows.isValidSignature({
    prevouts: spend.prevouts,
    psbt: spend.psbt,
    public_key: spend.signing_key,
    signature: witness[0],
  }), true, 'Final signature is valid');

  return;
});

// BIP 174: finalizers must fail an input with a signature of another type
test('A key spend signature with the wrong sighash type is not used', () => {
  const signed = externallySigned('internal key', {sighash: 0x01});
  const nonces = signed.nonces.map(n => n.public_nonce);

  // Other software signed SIGHASH_DEFAULT though the input says SIGHASH_ALL
  const signature = ref.partialSigAgg({
    nonces,
    keys: pks,
    message: messageOf(signed.spend),
    signatures: signed.partials.map(n => n.partial_signature),
    tweaks: signed.spend.tweaks,
  });

  const psbt = flows.withRawPair({
    psbt: signed.spend.psbt,
    type: '13',
    value: signature,
  });

  return checkNotFinalized(psbt);
});

// The key and leaf that a BIP 373 test vector spends with
const vectorSpend = psbt => {
  const [input] = decodePsbt({psbt}).inputs;
  const script = input.witness_utxo.script_pub;
  const [leaf] = input.taproot_leaf_scripts || [];

  return {
    leaf_hash: !!leaf ? ref.tapLeafHash(leaf.script) : undefined,
    prevouts: [{script, value: input.witness_utxo.tokens}],
    public_key: !!leaf ? vectors.aggregate_key.slice(2) : script.slice(4),
  };
};

// BIP 373 test vectors with every partial signature, made by Bitcoin Core
[2, 5, 8, 11].forEach(index => {
  const {description, psbt} = vectors.valid[index];

  // BIP 373 Finalizer: aggregate partial signatures made by other software
  test(`Finalizer makes a valid signature: ${description}`, () => {
    const spend = vectorSpend(psbt);
    const [witness] = flows.finalWitnesses(finalizePsbt({psbt}).psbt);

    equal(flows.isValidSignature({
      psbt,
      leaf_hash: spend.leaf_hash,
      prevouts: spend.prevouts,
      public_key: spend.public_key,
      signature: witness[0],
    }), true, 'Final signature is valid');

    return;
  });
});

// BIP 373 test vectors with participant keys only, made by Bitcoin Core
[0, 3, 6, 9].forEach(index => {
  const {description, psbt} = vectors.valid[index];

  // BIP 373 Signer: sign a PSBT made by other software
  test(`Participants sign and finalize: ${description}`, () => {
    const spend = vectorSpend(psbt);

    const signed = signPsbt({
      psbt,
      network: 'bitcoin',
      signing_keys: vectors.participants.map(n => n.mainnet_wif),
    });

    const [witness] = flows.finalWitnesses(finalizePsbt(signed).psbt);

    equal(flows.isValidSignature({
      psbt,
      leaf_hash: spend.leaf_hash,
      prevouts: spend.prevouts,
      public_key: spend.public_key,
      signature: witness[0],
    }), true, 'Final signature is valid');

    return;
  });
});

// BIP 373 Signer: nonces made by other software are not replaced
[1, 4, 7, 10].forEach(index => {
  const {description, psbt} = vectors.valid[index];

  test(`Signer keeps nonces made elsewhere: ${description}`, () => {
    const before = decodePsbt({psbt}).inputs[0].musig2_public_nonces;

    let signed;

    try {
      signed = signPsbt({
        psbt,
        network: 'bitcoin',
        signing_keys: vectors.participants.map(n => n.mainnet_wif),
      }).psbt;
    } catch (err) {
      return;
    }

    const [input] = decodePsbt({psbt: signed}).inputs;

    // BIP 327: signing with a nonce other than the one given is unsafe
    deepEqual(input.musig2_public_nonces, before, 'Nonces are kept');
    equal(input.musig2_partial_signatures, undefined, 'No partial sigs');

    return;
  });
});

// BIP 174: other signatures alongside MuSig2 rounds still finalize
test('A leaf signature alongside MuSig2 partial rounds finalizes', () => {
  const signed = externallySigned('internal key with a script tree');
  const {spend} = signed;

  // The key of the other leaf signs its leaf as another signer
  const withLeafSig = signPsbt({
    network: 'regtest',
    psbt: withFields(signed),
    signing_keys: [scenarios.other.wif],
  }).psbt;

  const [witness] = flows.finalWitnesses(finalizePsbt({
    psbt: withLeafSig,
  }).psbt);

  const isKeySpend = witness.length === 1;
  const [leaf] = inputOf(spend.psbt).taproot_leaf_scripts;

  equal(flows.isValidSignature({
    leaf_hash: isKeySpend ? undefined : ref.tapLeafHash(witness[1]),
    prevouts: spend.prevouts,
    psbt: spend.psbt,
    public_key: isKeySpend ? spend.signing_key : witness[1].slice(2, 66),
    signature: witness[0],
  }), true, 'Final signature is valid');

  equal(!!leaf, true, 'The input has a leaf script');

  return;
});
