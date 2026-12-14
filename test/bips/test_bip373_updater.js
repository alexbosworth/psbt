const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodePsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');

const {fundedPsbt} = flows;
const {inputOf} = flows;
const keys = [1, 2, 3].map(ref.keyPair);
const others = [4, 5].map(ref.keyPair);
const pks = keys.map(n => n.public_key);
const upper = hex => hex.toUpperCase();
const value = 100000;
const xOnlyOf = key => key.slice(2);

const aggregate = ref.keyAgg(pks).point.toString('hex');
const otherAggregate = ref.keyAgg(others.map(n => n.public_key)).point
  .toString('hex');

// A key derived from the aggregate key with BIP 328
const derived = path => ref.derive({
  path,
  chain_code: ref.musig2ChainCode,
  public_key: aggregate,
});

// A leaf script that checks a signature from a key
const pkScript = key => `20${xOnlyOf(key)}ac`;

// A script tree of a leaf with a key and a leaf of an unrelated key
const treeOf = ({internal_key, key}) => {
  const script = pkScript(key);
  const sibling = pkScript(others[0].public_key);
  const hash = ref.tapLeafHash(script);
  const root = ref.tapBranch(hash, ref.tapLeafHash(sibling));
  const output = ref.taprootOutput({internal_key, root});

  return {
    hash,
    output,
    root,
    script,
    leaf: {
      control_block: ref.controlBlock({
        internal_key,
        parity: output.parity,
        path: [ref.tapLeafHash(sibling)],
      }),
      script,
    },
  };
};

const participantsOf = (item, n) => item.musig2_participants || n;

// Pay to an output key directly, as rawtr() does
const rawtr = key => `5120${xOnlyOf(key)}`;

// Update a PSBT with the participants of an aggregate key
const withParticipants = (psbt, keys) => updatePsbt({
  psbt,
  musig2_participants: [{participant_keys: keys}],
});

// A tree with a key in a leaf and an unrelated internal key
const leafTree = key => treeOf({
  key,
  internal_key: xOnlyOf(others[1].public_key),
});

// BIP 373 Updater: output key is the aggregate key
test('Updater adds participants when the output key is an aggregate', () => {
  const {psbt} = fundedPsbt({spends: [{value, script: rawtr(aggregate)}]});

  // BIP 373 Updater: aggregate key may be the Taproot output key
  const updated = withParticipants(psbt, pks);

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 field: keys are in the order required for aggregation
test('Participant keys are kept in the order used for aggregation', () => {
  const order = [pks[1], pks[0], pks[2]];
  const unsorted = ref.keyAgg(order).point.toString('hex');

  equal(order.join() === ref.keySort(order).join(), false, 'Unsorted');

  const {psbt} = fundedPsbt({spends: [{value, script: rawtr(unsorted)}]});

  // BIP 373 PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS: order required for KeyAgg
  const updated = withParticipants(psbt, order);

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: unsorted,
    participant_keys: order,
  }]);

  return;
});

// BIP 373 field: if sorting was done the keys must be in sorted order
test('Participant keys sorted with KeySort stay in sorted order', () => {
  const sorted = ref.keySort(pks);
  const key = ref.keyAgg(sorted).point.toString('hex');
  const {psbt} = fundedPsbt({spends: [{value, script: rawtr(key)}]});

  // BIP 373: if sorting was done, then the keys must be in the sorted order
  const updated = withParticipants(psbt, sorted);

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: key,
    participant_keys: sorted,
  }]);

  return;
});

// BIP 373 Updater: the aggregate key may be the internal key
test('Updater adds participants when the internal key is an aggregate', () => {
  const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  // BIP 373 Updater: aggregate key may be the Taproot internal key
  const updated = withParticipants(psbt, pks);

  const input = inputOf(updated.psbt);

  equal(input.taproot_internal_key, xOnlyOf(aggregate), 'Internal key added');
  deepEqual(participantsOf(input), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: the aggregate key is the internal key of a script tree
test('Updater adds participants for an internal key with leaves', () => {
  const tree = treeOf({
    internal_key: xOnlyOf(aggregate),
    key: others[1].public_key,
  });
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});

  // BIP 373 Updater: fields given together in one call
  const together = updatePsbt({
    psbt,
    musig2_participants: [{participant_keys: pks}],
    taproot_inputs: [{
      internal_key: xOnlyOf(aggregate),
      leaf_scripts: [tree.leaf],
      vin: 0,
    }],
  });

  deepEqual(participantsOf(inputOf(together.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  // BIP 373 Updater: the same fields given over two calls
  const first = updatePsbt({
    psbt,
    taproot_inputs: [{
      internal_key: xOnlyOf(aggregate),
      leaf_scripts: [tree.leaf],
      vin: 0,
    }],
  });

  const second = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: first.psbt,
  });

  equal(second.psbt, together.psbt, 'Same PSBT from one call or two calls');

  return;
});

// BIP 373 Updater: the aggregate key may be directly in the script
test('Updater adds participants when a leaf script has the aggregate', () => {
  const tree = leafTree(aggregate);
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});

  // BIP 373 Updater: aggregate key may be directly in the script
  const updated = updatePsbt({
    psbt,
    musig2_participants: [{participant_keys: pks}],
    taproot_inputs: [{leaf_scripts: [tree.leaf], vin: 0}],
  });

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: fields contain the aggregate key, not the derived key
test('Participants of a derived internal key use the aggregate key', () => {
  const child = derived([1, 2]);
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  const updated = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/1/2',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
  });

  const input = inputOf(updated.psbt);

  // BIP 373 Updater: fields contain the aggregate pubkey, not the found key
  deepEqual(participantsOf(input), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  // BIP 373 Updater: add PSBT_IN_TAP_BIP32_DERIVATION from the aggregate
  deepEqual(
    input.bip32_derivations.find(n => n.public_key === xOnlyOf(child.key)),
    {
      fingerprint: ref.fingerprint(aggregate),
      leaf_hashes: [],
      path: 'm/1/2',
      public_key: xOnlyOf(child.key),
    }
  );

  equal(input.taproot_internal_key, xOnlyOf(child.key), 'Internal key');

  return;
});

// BIP 373 Updater: derived keys, given with upper case hex
test('Derived keys are found when hex is given in upper case', () => {
  const child = derived([0, 7]);
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  const lower = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/0/7',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
  });

  // Hex is case insensitive, so upper case gives the same PSBT
  const updated = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: upper(ref.fingerprint(aggregate)),
      path: 'm/0/7',
      public_key: upper(child.key),
    }],
    musig2_participants: [{participant_keys: pks.map(upper)}],
  });

  equal(updated.psbt, lower.psbt, 'Upper case hex gives the same PSBT');

  return;
});

// BIP 373 Updater: a key origin already in the PSBT is used to find a key
test('Participants are added after the derivation in an earlier call', () => {
  const child = derived([3, 4]);
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  const first = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/3/4',
      public_key: child.key,
    }],
  });

  // BIP 373 Updater: the key origin of the found key is already in the PSBT
  const second = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: first.psbt,
  });

  deepEqual(participantsOf(inputOf(second.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 field: the output key may be derived from the aggregate key
test('Participants are added for an output key derived from aggregate', () => {
  const child = derived([0, 3]);
  const {psbt} = fundedPsbt({spends: [{value, script: rawtr(child.key)}]});

  // BIP 373: it may instead be a parent key of the Taproot output key
  const updated = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/0/3',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
  });

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: a key in a script derived from the aggregate key
test('Participants of a derived leaf key use the aggregate key', () => {
  const child = derived([5]);
  const tree = leafTree(child.key);
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});

  const updated = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/5',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
    taproot_inputs: [{leaf_scripts: [tree.leaf], vin: 0}],
  });

  const input = inputOf(updated.psbt);

  deepEqual(participantsOf(input), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  // BIP 371: the key origin of a leaf key lists the leaves of the key
  deepEqual(
    input.bip32_derivations.find(n => n.public_key === xOnlyOf(child.key)),
    {
      fingerprint: ref.fingerprint(aggregate),
      leaf_hashes: [tree.hash],
      path: 'm/5',
      public_key: xOnlyOf(child.key),
    }
  );

  return;
});

// BIP 373 Updater: a key that is not derived from the aggregate key
test('A key origin not derived from the aggregate key is not used', () => {
  const child = derived([1, 2]);
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  // The path does not give the internal key
  const updated = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/2/1',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
  });

  equal(participantsOf(inputOf(updated.psbt), null), null, 'No field');

  return;
});

// BIP 373 Updater: only aggregate keys that the output involves are added
test('Participants are only added to inputs that use the aggregate', () => {
  const first = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});
  const second = ref.taprootOutput({internal_key: xOnlyOf(otherAggregate)});

  const {psbt} = fundedPsbt({
    spends: [{value, script: first.script}, {value, script: second.script}],
  });

  const updated = updatePsbt({
    psbt,
    musig2_participants: [
      {participant_keys: others.map(n => n.public_key)},
      {participant_keys: pks},
    ],
  });

  deepEqual(participantsOf(inputOf(updated.psbt, 0)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  deepEqual(participantsOf(inputOf(updated.psbt, 1)), [{
    aggregate_key: otherAggregate,
    participant_keys: others.map(n => n.public_key),
  }]);

  return;
});

// BIP 373 Updater: an input can use several aggregate keys
test('An input with two aggregate keys gets a field for each of them', () => {
  const tree = treeOf({internal_key: xOnlyOf(aggregate), key: otherAggregate});
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});

  const updated = updatePsbt({
    psbt,
    musig2_participants: [
      {participant_keys: pks},
      {participant_keys: others.map(n => n.public_key)},
    ],
    taproot_inputs: [{
      internal_key: xOnlyOf(aggregate),
      leaf_scripts: [tree.leaf],
      vin: 0,
    }],
  });

  const fields = participantsOf(inputOf(updated.psbt), []);

  deepEqual(
    fields.map(n => n.aggregate_key).sort(),
    [aggregate, otherAggregate].sort(),
    'Both aggregate keys have a participants field'
  );

  return;
});

// BIP 373 Updater: derivations of participant keys from participant xpubs
test('Participant key origins are added for an aggregate internal key', () => {
  const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  // BIP 373 Updater: if the updater has this derivation information, it
  // should also add PSBT_IN_TAP_BIP32_DERIVATION for each participant key
  const updated = updatePsbt({
    psbt,
    bip32_derivations: keys.map((n, i) => ({
      fingerprint: `0000000${i}`,
      path: `m/86'/0'/0'/0/${i}`,
      public_key: n.public_key,
    })),
    musig2_participants: [{participant_keys: pks}],
  });

  const origins = inputOf(updated.psbt).bip32_derivations || [];

  keys.forEach((n, i) => {
    deepEqual(
      origins.find(origin => origin.public_key === xOnlyOf(n.public_key)),
      {
        fingerprint: `0000000${i}`,
        leaf_hashes: [],
        path: `m/86'/0'/0'/0/${i}`,
        public_key: xOnlyOf(n.public_key),
      },
      `Participant ${i} has a taproot key origin`
    );
  });

  return;
});

// BIP 373 Updater: outputs get participants to aid in change detection
test('Updater adds output participants for an aggregate internal key', () => {
  const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});

  const {psbt} = fundedPsbt({
    outputs: [{script: output.script, value: value - flows.fee}],
    spends: [{value, script: flows.changeScript}],
  });

  // BIP 373 Updater: add PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS
  const updated = withParticipants(psbt, pks);

  const [out] = decodePsbt({psbt: updated.psbt}).outputs;

  deepEqual(out.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: output with the aggregate as its output key (rawtr)
test('Updater adds output participants for an aggregate output key', () => {
  const {psbt} = fundedPsbt({
    outputs: [{script: rawtr(aggregate), value: value - flows.fee}],
    spends: [{value, script: flows.changeScript}],
  });

  const updated = withParticipants(psbt, pks);

  const [out] = decodePsbt({psbt: updated.psbt}).outputs;

  deepEqual(out.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  // BIP 341: the aggregate key is the output key itself, not an internal key
  equal(out.taproot_internal_key, undefined, 'No internal key is claimed');

  return;
});

// BIP 373 Updater: outputs get PSBT_OUT_TAP_BIP32_DERIVATION too
test('Updater adds output participants for a derived internal key', () => {
  const child = derived([1, 9]);
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});

  const {psbt} = fundedPsbt({
    outputs: [{script: output.script, value: value - flows.fee}],
    spends: [{value, script: flows.changeScript}],
  });

  const updated = updatePsbt({
    psbt,
    bip32_derivations: [{
      fingerprint: ref.fingerprint(aggregate),
      path: 'm/1/9',
      public_key: child.key,
    }],
    musig2_participants: [{participant_keys: pks}],
  });

  const [out] = decodePsbt({psbt: updated.psbt}).outputs;

  deepEqual(out.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  equal(out.taproot_internal_key, xOnlyOf(child.key), 'Internal key added');

  deepEqual(
    out.bip32_derivations.find(n => n.public_key === xOnlyOf(child.key)),
    {
      fingerprint: ref.fingerprint(aggregate),
      leaf_hashes: [],
      path: 'm/1/9',
      public_key: xOnlyOf(child.key),
    }
  );

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PUB_NONCE: keydata with an optional leaf hash
test('Nonces and partial signatures are keyed by their keys and leaf', () => {
  const tree = leafTree(aggregate);
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});
  const nonce = ref.nonceGen().public_nonce;
  const partial = '01'.repeat(32);

  const updated = updatePsbt({
    psbt,
    musig2_partial_signatures: [{
      aggregate_key: upper(aggregate),
      leaf_hash: upper(tree.hash),
      partial_signature: upper(partial),
      participant_key: upper(pks[0]),
      vin: 0,
    }],
    musig2_public_nonces: [{
      aggregate_key: upper(aggregate),
      leaf_hash: upper(tree.hash),
      participant_key: upper(pks[0]),
      public_nonce: upper(nonce),
      vin: 0,
    }],
  });

  const input = inputOf(updated.psbt);

  // BIP 373: <participant pubkey> <aggregate pubkey> <32 byte leaf hash>
  deepEqual(input.musig2_public_nonces, [{
    aggregate_key: aggregate,
    leaf_hash: tree.hash,
    participant_key: pks[0],
    public_nonce: nonce,
  }]);

  deepEqual(input.musig2_partial_signatures, [{
    aggregate_key: aggregate,
    leaf_hash: tree.hash,
    partial_signature: partial,
    participant_key: pks[0],
  }]);

  return;
});

// BIP 174: keys must be unique, hex case does not make a different key
test('A nonce given twice in different hex case is a duplicate key', () => {
  const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});
  const nonce = ref.nonceGen().public_nonce;
  const key = flows.compressedOutputKey(output);

  throws(() => updatePsbt({
    psbt,
    musig2_public_nonces: [
      {
        aggregate_key: key,
        participant_key: pks[0],
        public_nonce: nonce,
        vin: 0,
      },
      {
        aggregate_key: upper(key),
        participant_key: upper(pks[0]),
        public_nonce: ref.nonceGen().public_nonce,
        vin: 0,
      },
    ],
  }));

  return;
});

// An output with the aggregate key in a leaf, with the taproot fields of
// the output given as raw attributes, as fields from other software
const leafOutput = () => {
  const tree = leafTree(aggregate);
  const sibling = pkScript(others[0].public_key);

  const {psbt} = fundedPsbt({
    outputs: [{script: tree.output.script, value: value - flows.fee}],
    spends: [{value, script: flows.changeScript}],
  });

  // BIP 371 PSBT_OUT_TAP_TREE: {<depth> <leaf version> <script>}*
  const attributes = [
    {type: '05', value: xOnlyOf(others[1].public_key), vout: 0},
    {
      type: '06',
      value: [tree.leaf.script, sibling].map(n => `01c022${n}`).join(''),
      vout: 0,
    },
  ];

  return {attributes, psbt};
};

// BIP 373 Updater: outputs with the aggregate key in a leaf script
test('Output participants are added for a leaf in an earlier tree', () => {
  const {attributes, psbt} = leafOutput();
  const tapTree = updatePsbt({psbt, additional_attributes: attributes});

  const updated = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: tapTree.psbt,
  });

  const [out] = decodePsbt({psbt: updated.psbt}).outputs;

  deepEqual(out.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: an updater that observes a Taproot output involving an
// aggregate key adds participants, whichever call gives the output fields
test('Output participants are added for a tree given in the same call', () => {
  const {attributes, psbt} = leafOutput();

  const updated = updatePsbt({
    psbt,
    additional_attributes: attributes,
    musig2_participants: [{participant_keys: pks}],
  });

  const [out] = decodePsbt({psbt: updated.psbt}).outputs;

  deepEqual(out.musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: a leaf script given as a raw field in the same call
test('Participants are added for a raw leaf field in the same call', () => {
  const tree = leafTree(aggregate);
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});

  // BIP 371 PSBT_IN_TAP_LEAF_SCRIPT: <control block> = <script> <version>
  const updated = updatePsbt({
    psbt,
    additional_attributes: [{
      type: `15${tree.leaf.control_block}`,
      value: `${tree.leaf.script}c0`,
      vin: 0,
    }],
    musig2_participants: [{participant_keys: pks}],
  });

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: a key origin given as a raw field in the same call
test('Participants are added for a raw key origin in the same call', () => {
  const child = derived([1, 2]);
  const output = ref.taprootOutput({internal_key: xOnlyOf(child.key)});
  const {psbt} = fundedPsbt({spends: [{value, script: output.script}]});

  // BIP 371 PSBT_IN_TAP_BIP32_DERIVATION: <hashes len> <fingerprint> <path>
  const origin = `00${ref.fingerprint(aggregate)}0100000002000000`;

  const updated = updatePsbt({
    psbt,
    additional_attributes: [
      {type: `16${xOnlyOf(child.key)}`, value: origin, vin: 0},
      {type: '17', value: xOnlyOf(child.key), vin: 0},
    ],
    musig2_participants: [{participant_keys: pks}],
  });

  deepEqual(participantsOf(inputOf(updated.psbt)), [{
    aggregate_key: aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 373 Updater: participant key origins list the leaves they sign
test('Participant key origins list the leaf of the aggregate key', () => {
  const tree = leafTree(aggregate);
  const {psbt} = fundedPsbt({spends: [{value, script: tree.output.script}]});

  const updated = updatePsbt({
    psbt,
    bip32_derivations: keys.map((n, i) => ({
      fingerprint: `0000000${i}`,
      path: `m/86'/0'/0'/0/${i}`,
      public_key: n.public_key,
    })),
    musig2_participants: [{participant_keys: pks}],
    taproot_inputs: [{leaf_scripts: [tree.leaf], vin: 0}],
  });

  const origins = inputOf(updated.psbt).bip32_derivations || [];

  // BIP 373 test vectors list the leaf hash for each participant key
  keys.forEach((n, i) => {
    deepEqual(
      origins.find(origin => origin.public_key === xOnlyOf(n.public_key)),
      {
        fingerprint: `0000000${i}`,
        leaf_hashes: [tree.hash],
        path: `m/86'/0'/0'/0/${i}`,
        public_key: xOnlyOf(n.public_key),
      },
      `Participant ${i} has a taproot key origin for the leaf`
    );
  });

  return;
});
