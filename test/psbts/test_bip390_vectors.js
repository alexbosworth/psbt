const {createHash} = require('node:crypto');
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {aggregateKeys} = require('./../../musig2');
const {createPsbt} = require('./../../');
const {derivePublicKey} = require('./../../bip32');
const {musig2ChainCode} = require('./../../bip32/constants');
const {musig2Sessions} = require('./../../');
const {sortKeys} = require('./../../musig2');
const {taprootCommitment} = require('./../../utxos');
const {taprootLeafHash} = require('./../../utxos');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip390_musig_descriptors');

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const leafVersion = 0xc0;
const sha256 = data => createHash('sha256').update(data).digest();
const xOnlyOf = key => bufferAsHex(key.subarray(1));

// The fingerprint of a key is the start of its hash160
const fingerprintOf = key => {
  const hash = createHash('ripemd160').update(sha256(key)).digest();

  return bufferAsHex(hash.subarray(0, 4));
};

// Decode a base58check encoded extended public key
const decodeXpub = xpub => {
  const number = [...xpub].reduce((sum, char) => {
    return sum * 58n + BigInt(alphabet.indexOf(char));
  },
  0n);

  const data = hexAsBuffer(number.toString(16).padStart(82 * 2, '0'));

  const payload = data.subarray(0, -4);

  const checksum = sha256(sha256(payload)).subarray(0, 4);

  equal(bufferAsHex(data.subarray(-4)), bufferAsHex(checksum), 'Checksum');

  return {
    chain_code: payload.subarray(13, 45),
    public_key: payload.subarray(45, 78),
  };
};

// The keys and paths that the descriptors of the vectors use
const [xpubA, xpubB] = [
  'xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL',
  'xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y',
].map(decodeXpub);

const keyB = '03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659';
const keyC = '023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66';
const keyD = '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';

const wifKey = (() => {
  const {private_key} = decodeWif({
    network: 'btc',
    wif: 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S',
  });

  return bufferAsHex(from(pointFromScalar(private_key, true)));
})();

// A child of an extended public key, as BIP 32 CKDpub derives it
const childOf = (xpub, path) => derivePublicKey({...xpub, path}).public_key;

// Keys are sorted, then aggregated, as BIP 390 requires
const aggregateOf = keys => aggregateKeys({
  public_keys: sortKeys({public_keys: keys.map(hexAsBuffer)}).sorted,
  tweaks: [],
}).point;

// The child of an aggregate key along a BIP 328 path
const derivedOf = (aggregate, path) => derivePublicKey({
  path,
  chain_code: hexAsBuffer(musig2ChainCode),
  public_key: aggregate,
}).public_key;

// A tr() output of an internal key and an optional single leaf script
const trScript = (internalKey, script) => {
  const rootHash = !script ? undefined : taprootLeafHash({
    script,
    version: leafVersion,
  }).hash;

  const {output_key} = taprootCommitment({
    internal_key: internalKey,
    merkle_root: rootHash,
  });

  return `5120${output_key}`;
};

const rawtrScript = key => `5120${key}`;
const pk = key => `20${key}ac`;

const aggregateXpubs = aggregateOf([xpubA, xpubB].map(n => {
  return bufferAsHex(n.public_key);
}));

// Each vector's descriptor written out as the keys and scripts it describes
const outputs = [
  // rawtr(musig(WIF,B,C))
  () => [rawtrScript(xOnlyOf(aggregateOf([wifKey, keyB, keyC])))],

  // tr(musig(D,B,C))
  () => [trScript(xOnlyOf(aggregateOf([keyD, keyB, keyC])))],

  // rawtr(musig(xpubA,xpubB)/0/*)
  () => [0, 1, 2].map(i => {
    return rawtrScript(xOnlyOf(derivedOf(aggregateXpubs, `m/0/${i}`)));
  }),

  // tr(musig(xpubA,xpubB)/0/*,pk(D))
  () => [0, 1, 2].map(i => {
    const internal = xOnlyOf(derivedOf(aggregateXpubs, `m/0/${i}`));

    return trScript(internal, pk(keyD.slice(2)));
  }),

  // tr(D,pk(musig(xpubA,xpubB)/0/*))
  () => [0, 1, 2].map(i => {
    const leafKey = xOnlyOf(derivedOf(aggregateXpubs, `m/0/${i}`));

    return trScript(keyD.slice(2), pk(leafKey));
  }),

  // tr(musig(xpubA/1,xpubA/1)/2)
  () => {
    const participant = bufferAsHex(childOf(xpubA, 'm/1'));

    const aggregate = aggregateOf([participant, participant]);

    return [trScript(xOnlyOf(derivedOf(aggregate, 'm/2')))];
  },
];

equal(outputs.length, vectors.valid.length, 'Every valid vector is covered');

vectors.valid.forEach(({descriptor, scripts}, i) => {
  return test(`BIP 390 valid descriptor: ${descriptor}`, () => {
    equal(outputs[i]().join(), scripts.join(), 'Got expected scripts');

    return;
  });
});

test('BIP 390 keys are sorted before they are aggregated', () => {
  // The descriptor's written order is not the sorted order
  const written = [wifKey, keyB, keyC];

  const {sorted} = sortKeys({public_keys: written.map(hexAsBuffer)});

  equal(sorted.map(bufferAsHex).join() !== written.join(), true, 'Unsorted');

  // Aggregating in the written order gives a different, wrong, output
  const unsorted = aggregateKeys({
    public_keys: written.map(hexAsBuffer),
    tweaks: [],
  });

  const [expected] = vectors.valid[0].scripts;

  equal(rawtrScript(xOnlyOf(unsorted.point)) !== expected, true, 'Differs');

  return;
});

// The invalid derivations from an aggregate key are rejected
[
  ['musig() cannot have hardened derivation steps', `m/0'/0`],
  ['musig() cannot have hardened child derivation', `m/0/0'`],
].forEach(([description, path]) => {
  const vector = vectors.invalid.find(n => n.description === description);

  return test(`BIP 390 invalid descriptor: ${vector.description}`, () => {
    throws(
      () => derivedOf(aggregateXpubs, path),
      new Error('ExpectedUnhardenedPathToDerivePublicKey'),
      'Hardened derivation from an aggregate key is rejected'
    );

    return;
  });
});

// A PSBT that spends an output with a key derived from an aggregate key
const spendOf = args => {
  const {derived_key, index, internal_key, leaf, output_script} = args;

  const participantKeys = sortKeys({
    public_keys: [xpubA, xpubB].map(n => n.public_key),
  }).sorted.map(bufferAsHex);

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 50000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const amount = hexAsBuffer('a086010000000000');
  const script = hexAsBuffer(output_script);
  const fingerprint = fingerprintOf(aggregateXpubs);
  const path = hexAsBuffer(`000000000${index}000000`);

  // A rawtr() output key gets its taproot key origin as a raw field
  const isRaw = !internal_key;

  const origins = !isRaw ? [] : [{
    type: `16${derived_key}`,
    value: bufferAsHex(concat([from([0]), hexAsBuffer(fingerprint), path])),
    vin: 0,
  }];

  const withUtxo = updatePsbt({
    additional_attributes: [
      {
        type: '01',
        value: bufferAsHex(concat([amount, from([script.length]), script])),
        vin: 0,
      },
      ...origins,
    ],
    psbt: unsigned.psbt,
  });

  const rootHash = !leaf ? undefined : taprootLeafHash({
    script: leaf,
    version: leafVersion,
  }).hash;

  const controlBlock = !leaf ? undefined : (() => {
    const {parity} = taprootCommitment({internal_key, merkle_root: rootHash});

    return bufferAsHex(concat([
      from([leafVersion | parity]),
      hexAsBuffer(internal_key),
    ]));
  })();

  // The derived key has the origin of the aggregate key's fingerprint
  return updatePsbt({
    bip32_derivations: isRaw ? [] : [{
      fingerprint,
      path: `m/0/${index}`,
      public_key: derived_key,
    }],
    musig2_participants: [{participant_keys: participantKeys}],
    psbt: withUtxo.psbt,
    taproot_inputs: !internal_key ? [] : [{
      internal_key,
      leaf_scripts: !leaf ? [] : [{control_block: controlBlock, script: leaf}],
      root_hash: rootHash,
      vin: 0,
    }],
  }).psbt;
};

// The MuSig2 session of each output that a derived aggregate key spends
[0, 1, 2].forEach(index => {
  const derived = xOnlyOf(derivedOf(aggregateXpubs, `m/0/${index}`));

  test(`BIP 390 rawtr() session for child ${index}`, () => {
    const [script] = vectors.valid[2].scripts.slice(index);

    const psbt = spendOf({
      index,
      derived_key: derived,
      output_script: script,
    });

    const [session] = musig2Sessions({psbt}).sessions;

    equal(session.public_key, derived, 'Signs as the derived output key');
    equal(session.is_internal_key, false, 'No taproot tweak');
    equal(session.tweaks.length, 2, 'A plain tweak for each step');

    return;
  });

  test(`BIP 390 tr() internal key session for child ${index}`, () => {
    const [script] = vectors.valid[3].scripts.slice(index);

    const psbt = spendOf({
      index,
      derived_key: derived,
      internal_key: derived,
      leaf: pk(keyD.slice(2)),
      output_script: script,
    });

    const [session] = musig2Sessions({psbt}).sessions;

    equal(session.public_key, script.slice(4), 'Signs as the output key');
    equal(session.is_internal_key, true, 'Signs as the internal key');
    equal(session.tweaks.length, 3, 'Derivation and taproot tweaks');

    return;
  });

  test(`BIP 390 tr() leaf session for child ${index}`, () => {
    const [script] = vectors.valid[4].scripts.slice(index);

    const psbt = spendOf({
      index,
      derived_key: derived,
      internal_key: keyD.slice(2),
      leaf: pk(derived),
      output_script: script,
    });

    const [session] = musig2Sessions({psbt}).sessions;

    equal(session.public_key, derived, 'Signs as the leaf key');
    equal(!!session.leaf_hash, true, 'Signs for the leaf');
    equal(session.tweaks.length, 2, 'A plain tweak for each step');

    return;
  });

  return;
});

test('BIP 390 repeated participants are not supported in a PSBT', () => {
  const participant = bufferAsHex(childOf(xpubA, 'm/1'));

  const aggregate = aggregateOf([participant, participant]);

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 50000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const script = hexAsBuffer(rawtrScript(xOnlyOf(aggregate)));

  const amount = hexAsBuffer('a086010000000000');

  const withUtxo = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: bufferAsHex(concat([amount, from([script.length]), script])),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  });

  // BIP 390 allows a repeated key, but a PSBT keys fields by participant
  throws(
    () => updatePsbt({
      musig2_participants: [{participant_keys: [participant, participant]}],
      psbt: withUtxo.psbt,
    }),
    new Error('UnsupportedRepeatedMusig2ParticipantKey'),
    'Repeated participants are not added to a PSBT'
  );

  // A PSBT from elsewhere can still have repeated participants
  const {psbt} = updatePsbt({
    additional_attributes: [{
      type: `1a${bufferAsHex(aggregate)}`,
      value: `${participant}${participant}`,
      vin: 0,
    }],
    psbt: withUtxo.psbt,
  });

  throws(
    () => musig2Sessions({psbt}),
    new Error('UnsupportedRepeatedMusig2ParticipantKey'),
    'Repeated participants have no PSBT signing session'
  );

  return;
});
