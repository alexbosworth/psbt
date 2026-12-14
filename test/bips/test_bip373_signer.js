const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');

const {externalNonces} = flows;
const {externalPartials} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {messageOf} = scenarios;
const {pks} = scenarios;
const {scenario} = scenarios;
const {xOnlyOf} = scenarios;

// Sign a PSBT with keys
const signWith = (psbt, signers) => signPsbt({
  psbt,
  network: 'regtest',
  signing_keys: signers.map(n => n.wif),
}).psbt;

// The MuSig2 field of a participant
const fieldOf = (list, key) => {
  return (list || []).find(n => n.participant_key === key);
};

// Finalize a scenario PSBT and check its witness against the BIP texts
const checkFinal = (spend, psbt) => {
  const [witness] = flows.finalWitnesses(finalizePsbt({psbt}).psbt);

  // BIP 341: a script path spend has the leaf script and control block
  if (!!spend.leaf) {
    deepEqual(witness.slice(1), [spend.leaf.script, spend.leaf.control_block]);
  } else {
    equal(witness.length, 1, 'A key path spend has only a signature');
  }

  // BIP 373 Signer: PartialSigAgg gives a BIP 340 compatible signature
  equal(flows.isValidSignature({
    psbt,
    leaf_hash: spend.leaf_hash,
    prevouts: spend.prevouts,
    public_key: spend.signing_key,
    signature: witness[0],
  }), true, 'Final signature is valid for the key being spent');

  return;
};

scenarios.kinds.forEach(kind => {
  // BIP 373 Signer: a signer that knows every participant key signs alone
  test(`Every participant signs in one call for the ${kind}`, () => {
    const spend = scenario(kind);

    return checkFinal(spend, signWith(spend.psbt, keys));
  });

  // BIP 373 Signer: participants using other software and this signer
  test(`Signer works with other MuSig2 software for the ${kind}`, () => {
    const spend = scenario(kind);
    const message = messageOf(spend);

    // BIP 373 Signer: other participants add PSBT_IN_MUSIG2_PUB_NONCE
    const rounds = externalNonces({
      aggregate_key: spend.aggregate_key,
      leaf_hash: spend.leaf_hash,
      signers: keys.slice(0, 2),
    });

    const withNonces = updatePsbt({
      musig2_public_nonces: rounds.map(n => n.update),
      psbt: spend.psbt,
    });

    // BIP 373 Signer: the last participant adds its nonce and partial sig
    const signed = signWith(withNonces.psbt, [keys[2]]);
    const input = inputOf(signed);

    const nonces = pks.map(key => fieldOf(input.musig2_public_nonces, key));
    const partial = fieldOf(input.musig2_partial_signatures, pks[2]);

    equal(nonces.every(n => !!n), true, 'Every participant has a nonce');
    equal(!!partial, true, 'Signer adds its partial signature');

    // BIP 373: fields are keyed by the key that the signature is for
    equal(partial.aggregate_key, spend.aggregate_key, 'Aggregate keydata');
    equal(partial.leaf_hash, spend.leaf_hash, 'Leaf hash keydata');
    equal(nonces[2].aggregate_key, spend.aggregate_key, 'Nonce keydata');

    // BIP 327 PartialSigVerify: the partial signature is valid with tweaks
    equal(ref.partialSigVerify({
      message,
      keys: pks,
      nonces: nonces.map(n => n.public_nonce),
      participant_key: pks[2],
      partial_signature: partial.partial_signature,
      public_nonce: nonces[2].public_nonce,
      tweaks: spend.tweaks,
    }), true, 'Partial signature is valid for BIP 327 PartialSigVerify');

    // BIP 373 Signer: other participants add their partial signatures
    const partials = externalPartials({
      message,
      rounds,
      aggregate_key: spend.aggregate_key,
      keys: pks,
      leaf_hash: spend.leaf_hash,
      nonces,
      tweaks: spend.tweaks,
    });

    const complete = updatePsbt({
      musig2_partial_signatures: partials,
      psbt: signed,
    });

    return checkFinal(spend, complete.psbt);
  });

  // BIP 373 Signer: signers apply the tweaks of the key being spent
  test(`Session values match BIP 327 and BIP 341 for the ${kind}`, () => {
    const spend = scenario(kind);
    const [session] = musig2Sessions({psbt: spend.psbt}).sessions;

    deepEqual(
      {
        aggregate_key: session.aggregate_key,
        leaf_hash: session.leaf_hash,
        message: session.message,
        participant_keys: session.participant_keys,
        public_key: session.public_key,
        tweaks: session.tweaks.map(n => ({
          is_xonly: n.is_xonly,
          tweak: n.tweak,
        })),
      },
      {
        aggregate_key: spend.aggregate_key,
        leaf_hash: spend.leaf_hash,
        message: messageOf(spend),
        participant_keys: pks,
        public_key: spend.signing_key,
        tweaks: spend.tweaks,
      }
    );

    return;
  });
});

// Participants with an aggregate key that has an odd y
const odd = scenarios.setOf([31, 131, 231]);

scenarios.kinds.forEach(kind => {
  // BIP 373: the compressed aggregate key keeps its evenness byte
  test(`Participants with an odd aggregate key sign the ${kind}`, () => {
    const spend = odd.scenario(kind);

    equal(odd.aggregate.slice(0, 2), '03', 'Aggregate key has an odd y');

    const signed = signPsbt({
      network: 'regtest',
      psbt: spend.psbt,
      signing_keys: odd.keys.map(n => n.wif),
    });

    return checkFinal(spend, signed.psbt);
  });
});

// BIP 373 Signer: a signer does not replace a nonce it finds for its key
test('Signer keeps a nonce for its key that was made elsewhere', () => {
  const spend = scenario('internal key');

  // Every participant has a nonce, including one for the signing key that
  // the signer does not have the secret nonce of
  const rounds = externalNonces({
    aggregate_key: spend.aggregate_key,
    signers: keys,
  });

  const {psbt} = updatePsbt({
    musig2_public_nonces: rounds.map(n => n.update),
    psbt: spend.psbt,
  });

  const signed = signWith(psbt, [keys[2]]);
  const input = inputOf(signed);

  // BIP 327: a partial signature has to use the nonce that others aggregate
  equal(
    fieldOf(input.musig2_public_nonces, pks[2]).public_nonce,
    rounds[2].update.public_nonce,
    'The nonce of the signing key is not replaced'
  );

  const partial = fieldOf(input.musig2_partial_signatures, pks[2]);

  // A partial signature would have to be valid for the nonce in the PSBT
  if (!!partial) {
    equal(ref.partialSigVerify({
      keys: pks,
      message: messageOf(spend),
      nonces: rounds.map(n => n.update.public_nonce),
      participant_key: pks[2],
      partial_signature: partial.partial_signature,
      public_nonce: rounds[2].update.public_nonce,
      tweaks: spend.tweaks,
    }), true, 'Partial signature is valid for the existing nonce');
  }

  return;
});

// BIP 373 Signer: only participants sign
test('A key that is not a participant does not sign', () => {
  const spend = scenario('internal key');

  const signed = signWith(spend.psbt, [scenarios.other]);

  equal(signed, spend.psbt, 'Nothing is added by a key that is not a signer');

  return;
});

// BIP 373 field: participants are in the order required for aggregation
test('Participants that do not aggregate to the key are not signed', () => {
  const spend = scenario('output key');

  // A participants field from other software with the keys out of order
  const wrongOrder = [pks[1], pks[0], pks[2]];
  const type = `1a${scenarios.aggregate}`;

  const {psbt} = updatePsbt({
    additional_attributes: [{type, value: wrongOrder.join(''), vin: 0}],
    psbt: spend.psbt,
  });

  const input = inputOf(signWith(psbt, keys));

  // BIP 327 KeyAgg: the listed keys give another key, so signing for the
  // output key with them would make an invalid signature
  equal(input.musig2_partial_signatures, undefined, 'No partial signatures');
  equal(input.taproot_key_spend_sig, undefined, 'No key spend signature');

  return;
});

// BIP 373 Signer: each input is signed for its own aggregate key
test('Inputs with different aggregate keys are signed in one call', () => {
  const others = [21, 22].map(ref.keyPair);
  const otherKeys = others.map(n => n.public_key);
  const otherAggregate = ref.keyAgg(otherKeys).point.toString('hex');
  const first = ref.taprootOutput({
    internal_key: xOnlyOf(scenarios.aggregate),
  });
  const second = ref.taprootOutput({internal_key: xOnlyOf(otherAggregate)});

  const spends = [
    {script: first.script, value: scenarios.value},
    {script: second.script, value: scenarios.value},
  ];

  const funded = flows.fundedPsbt({spends});

  const {psbt} = updatePsbt({
    musig2_participants: [
      {participant_keys: pks},
      {participant_keys: otherKeys},
    ],
    psbt: funded.psbt,
  });

  const signed = signWith(psbt, [...keys, ...others]);
  const witnesses = flows.finalWitnesses(finalizePsbt({psbt: signed}).psbt);

  [first, second].forEach((output, vin) => {
    equal(flows.isValidSignature({
      psbt,
      vin,
      prevouts: spends,
      public_key: output.output_key,
      signature: witnesses[vin][0],
    }), true, `Input ${vin} has a valid signature`);
  });

  return;
});

// BIP 373 Signer: signing a completed input again keeps it valid
test('Signing an input with every partial signature keeps it valid', () => {
  const spend = scenario('derived internal key');
  const signed = signWith(spend.psbt, keys);

  return checkFinal(spend, signWith(signed, keys));
});

// BIP 373 PSBT_IN_MUSIG2_PUB_NONCE: one nonce for each leaf that is signed
test('An aggregate key in two leaves has a session for each leaf', () => {
  const child = scenarios.derived([0]);
  const internalKey = xOnlyOf(scenarios.other.public_key);

  const leaves = [scenarios.aggregate, child.key].map(key => {
    const script = `20${xOnlyOf(key)}ac`;

    return {key, script, hash: ref.tapLeafHash(script)};
  });

  const root = ref.tapBranch(leaves[0].hash, leaves[1].hash);
  const output = ref.taprootOutput({root, internal_key: internalKey});
  const prevouts = [{script: output.script, value: scenarios.value}];

  const leafScripts = leaves.map((leaf, i) => ({
    control_block: ref.controlBlock({
      internal_key: internalKey,
      parity: output.parity,
      path: [leaves[1 - i].hash],
    }),
    script: leaf.script,
  }));

  const {psbt} = updatePsbt({
    bip32_derivations: [{
      fingerprint: ref.fingerprint(scenarios.aggregate),
      path: 'm/0',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
    psbt: flows.fundedPsbt({spends: prevouts}).psbt,
    taproot_inputs: [{
      internal_key: internalKey,
      leaf_scripts: leafScripts,
      vin: 0,
    }],
  });

  const {sessions} = musig2Sessions({psbt});

  // BIP 373: keydata is the key found in the script, with the leaf hash
  deepEqual(
    sessions.map(n => `${n.aggregate_key}:${n.leaf_hash}`).sort(),
    leaves.map(n => `${n.key}:${n.hash}`).sort(),
    'A session for each leaf'
  );

  sessions.forEach(session => {
    equal(
      session.message,
      messageOf({psbt, prevouts, leaf_hash: session.leaf_hash}),
      'Each leaf has its own BIP 341 message'
    );
  });

  const signed = signWith(psbt, keys);
  const [witness] = flows.finalWitnesses(finalizePsbt({psbt: signed}).psbt);
  const leaf = leaves.find(n => n.script === witness[1]);

  equal(flows.isValidSignature({
    prevouts,
    psbt,
    leaf_hash: leaf.hash,
    public_key: xOnlyOf(leaf.key),
    signature: witness[0],
  }), true, 'Final signature is valid for its leaf');

  return;
});

// BIP 341: each input signs its own message, even with the same key
test('Inputs spending the same aggregate key are each signed', () => {
  const output = ref.taprootOutput({
    internal_key: xOnlyOf(scenarios.aggregate),
  });

  const spends = [
    {script: output.script, value: scenarios.value},
    {script: output.script, value: scenarios.value + 1},
  ];

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: flows.fundedPsbt({spends}).psbt,
  });

  const signed = signWith(psbt, keys);
  const witnesses = flows.finalWitnesses(finalizePsbt({psbt: signed}).psbt);

  witnesses.forEach(([signature], vin) => {
    equal(flows.isValidSignature({
      psbt,
      signature,
      vin,
      prevouts: spends,
      public_key: output.output_key,
    }), true, `Input ${vin} has a valid signature`);
  });

  return;
});

// BIP 373: an aggregate key directly in a k of n leaf script with a key
test('An aggregate key in a multi_a leaf with another key signs', () => {
  const internalKey = xOnlyOf(ref.keyPair(78).public_key);
  const other = ref.keyPair(77);

  // <aggregate> CHECKSIG <other> CHECKSIGADD 2 NUMEQUAL
  const script = [
    `20${xOnlyOf(scenarios.aggregate)}ac`,
    `20${xOnlyOf(other.public_key)}ba`,
    '529c',
  ].join('');

  const hash = ref.tapLeafHash(script);
  const output = ref.taprootOutput({internal_key: internalKey, root: hash});
  const prevouts = [{script: output.script, value: scenarios.value}];

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: flows.fundedPsbt({spends: prevouts}).psbt,
    taproot_inputs: [{
      leaf_scripts: [{
        control_block: ref.controlBlock({
          internal_key: internalKey,
          parity: output.parity,
        }),
        script,
      }],
      vin: 0,
    }],
  });

  const signed = signWith(psbt, [...keys, other]);
  const [witness] = flows.finalWitnesses(finalizePsbt({psbt: signed}).psbt);

  // BIP 342: CHECKSIGADD takes signatures in reverse order of their keys
  const [otherSig, aggregateSig] = witness;

  [[otherSig, other.public_key], [aggregateSig, scenarios.aggregate]]
    .forEach(([signature, key]) => {
      equal(flows.isValidSignature({
        prevouts,
        psbt,
        signature,
        leaf_hash: hash,
        public_key: xOnlyOf(key),
      }), true, `Valid signature for ${key}`);
    });

  return;
});
