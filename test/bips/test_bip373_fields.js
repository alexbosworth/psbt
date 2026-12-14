const {deepEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const vectors = require('./../fixtures/bip373_psbts');

const {withRawPair} = flows;
const keys = vectors.participants.map(n => n.public_key.toLowerCase());
const nonce = `${keys[0]}${keys[1]}`;
const aggregate = vectors.aggregate_key;
const leafHash = 'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c';

// A PSBT with an input that spends the vector aggregate key, without fields
const spend = flows.fundedPsbt({
  spends: [{script: `5120${aggregate.slice(2)}`, value: 100000}],
}).psbt;

// A PSBT with a taproot output for the vector aggregate key
const receive = vectors.valid[12].psbt;

// An x value with no point on the curve
const notOnCurve = `02${'00'.repeat(31)}05`;

// Valid and invalid PSBTs in the BIP 373 test vectors
vectors.valid.forEach(({description, psbt}) => {
  return test(`BIP 373 valid PSBT decodes: ${description}`, () => {
    decodePsbt({psbt});

    return;
  });
});

vectors.invalid.forEach(({description, psbt}) => {
  return test(`BIP 373 invalid PSBT is rejected: ${description}`, () => {
    throws(() => decodePsbt({psbt}));

    return;
  });
});

// BIP 373 PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS: <33 byte key>* value
test('Participant keys that are not 33 bytes each are rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1a${aggregate}`,
      value: `${keys.join('')}00`,
    }),
  }));

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS: compressed participant keys
test('A participant key that is not compressed is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1a${aggregate}`,
      value: `04${keys[0].slice(2)}${keys[1]}`,
    }),
  }));

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS: compressed aggregate keydata
test('An aggregate keydata that is not a compressed key is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1a05${aggregate.slice(2)}`,
      value: keys.join(''),
    }),
  }));

  return;
});

// BIP 373: a compressed public key is a point on the curve
test('A participant key that is not a point is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1a${aggregate}`,
      value: `${keys[0]}${notOnCurve}`,
    }),
  }));

  return;
});

// BIP 373 PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS: <33 byte key>* value
test('Output participant keys that are not 33 bytes are rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: receive,
      type: `08${aggregate}`,
      value: keys[0].slice(2),
      vout: 1,
    }),
  }));

  return;
});

// BIP 373 PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS: 0x08 <33 byte aggregate>
test('An output participants field decodes for its output', () => {
  const psbt = withRawPair({
    psbt: receive,
    type: `08${aggregate}`,
    value: keys.join(''),
    vout: 1,
  });

  deepEqual(decodePsbt({psbt}).outputs[1].musig2_participants, [{
    aggregate_key: aggregate,
    participant_keys: keys,
  }]);

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PUB_NONCE: <33> <33> <32 byte hash or omitted>
test('A nonce keydata with a short leaf hash is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1b${keys[0]}${aggregate}${leafHash.slice(2)}`,
      value: nonce,
    }),
  }));

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PUB_NONCE: <66 byte public nonce>
test('A public nonce that is not 66 bytes is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1b${keys[0]}${aggregate}`,
      value: `${nonce}00`,
    }),
  }));

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PUB_NONCE: a leaf hash is kept with the nonce
test('A nonce keyed with a leaf hash decodes with the leaf hash', () => {
  const psbt = withRawPair({
    psbt: spend,
    type: `1b${keys[0]}${aggregate}${leafHash}`,
    value: nonce,
  });

  deepEqual(decodePsbt({psbt}).inputs[0].musig2_public_nonces, [{
    aggregate_key: aggregate,
    leaf_hash: leafHash,
    participant_key: keys[0],
    public_nonce: nonce,
  }]);

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PARTIAL_SIG: <33> <33> <32 byte hash or omitted>
test('A partial signature keydata with a long leaf hash is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1c${keys[0]}${aggregate}${leafHash}00`,
      value: '01'.repeat(32),
    }),
  }));

  return;
});

// BIP 373 PSBT_IN_MUSIG2_PARTIAL_SIG: participant key is compressed
test('A partial signature for an uncompressed key is rejected', () => {
  throws(() => decodePsbt({
    psbt: withRawPair({
      psbt: spend,
      type: `1c04${keys[0].slice(2)}${aggregate}`,
      value: '01'.repeat(32),
    }),
  }));

  return;
});

// BIP 390: participant public keys may be repeated in a musig() expression
test('A participants field with a repeated key is a valid field', () => {
  const repeated = ref.keyAgg([keys[0], keys[0]]).point.toString('hex');

  const psbt = withRawPair({
    psbt: spend,
    type: `1a${repeated}`,
    value: `${keys[0]}${keys[0]}`,
  });

  const [input] = decodePsbt({psbt}).inputs;

  deepEqual(input.musig2_participants, [{
    aggregate_key: repeated,
    participant_keys: [keys[0], keys[0]],
  }]);

  return;
});
