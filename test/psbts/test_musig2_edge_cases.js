const {equal} = require('node:assert').strict;
const {randomBytes} = require('node:crypto');
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {aggregateKeys} = require('./../../musig2');
const {aggregateNonces} = require('./../../musig2');
const {combinePsbts} = require('./../../');
const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {generateNonce} = require('./../../musig2');
const {musig2Sessions} = require('./../../');
const {partialSign} = require('./../../musig2');
const {signPsbt} = require('./../../');
const taggedHash = require('./../../musig2/tagged_hash');
const {taprootCommitment} = require('./../../utxos');
const {taprootLeafHash} = require('./../../utxos');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const {compare} = Buffer;
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const leafVersion = 0xc0;
const network = 'bitcoin';
const singleWif = 'L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ';
const tokens = 100000;
const xOnlyOf = key => key.slice(2);

// The participants of the vectors, and a key that signs on its own
const wifs = vectors.participants.map(n => n.mainnet_wif);

const keyOf = wif => {
  const {private_key} = decodeWif({wif, network: 'btc'});

  return {
    private_key,
    public_key: bufferAsHex(from(pointFromScalar(private_key, true))),
  };
};

const participants = wifs.map(keyOf);
const single = keyOf(singleWif);

// Aggregate keys of every participant, and of the first two
const aggregateOf = keys => bufferAsHex(aggregateKeys({
  public_keys: keys.map(n => hexAsBuffer(n.public_key)),
  tweaks: [],
}).point);

const allKeys = participants.map(n => n.public_key);
const firstTwo = allKeys.slice(0, 2);
const aggregateAll = aggregateOf(participants);
const aggregateTwo = aggregateOf(participants.slice(0, 2));

// A key without a known private key, for outputs that only spend by a leaf
const unspendableKey = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';

// Leaf scripts that check a key, and that check two keys with multi_a
const checkSig = key => `20${key}ac`;
const twoOfTwo = (a, b) => `20${a}ac20${b}ba529c`;

// The control blocks of a script tree of one or two leaves
const treeOf = ({internal_key, scripts}) => {
  const hashes = scripts.map(script => {
    return taprootLeafHash({script, version: leafVersion}).hash;
  });

  const branch = hashes.length === 1 ? hexAsBuffer(hashes[0]) : taggedHash({
    data: concat(hashes.map(hexAsBuffer).sort(compare)),
    tag: 'TapBranch',
  }).hash;

  const rootHash = !scripts.length ? undefined : bufferAsHex(branch);

  const commitment = taprootCommitment({
    internal_key,
    merkle_root: rootHash,
  });

  // Each leaf has the other leaf as its merkle path
  const leafScripts = scripts.map((script, i) => ({
    script,
    control_block: bufferAsHex(concat([
      from([leafVersion | commitment.parity]),
      hexAsBuffer(internal_key),
      ...hashes.filter((_, j) => j !== i).map(hexAsBuffer),
    ])),
  }));

  return {
    leaf_scripts: leafScripts,
    output_key: commitment.output_key,
    root_hash: rootHash,
  };
};

// A PSBT spending taproot outputs to one output, with MuSig2 participants
const psbtOf = ({aggregates, inputs, outputs}) => {
  const unsigned = createPsbt({
    outputs: (outputs || [1]).map(() => ({
      script: `0014${'11'.repeat(20)}`,
      tokens: tokens / 2,
    })),
    utxos: inputs.map((_, i) => ({id: `${i + 1}`.repeat(64), vout: 0})),
  });

  const trees = inputs.map(input => {
    // An output key that is not tweaked has no internal key
    if (!!input.output_key) {
      return {output_key: input.output_key};
    }

    return {...treeOf(input), internal_key: input.internal_key};
  });

  const amount = from('a086010000000000', 'hex');

  const withUtxos = updatePsbt({
    additional_attributes: trees.map((tree, vin) => {
      const script = hexAsBuffer(`5120${tree.output_key}`);

      return {
        vin,
        type: '01',
        value: bufferAsHex(concat([amount, from([script.length]), script])),
      };
    }),
    psbt: unsigned.psbt,
  });

  const taproot = trees
    .map((tree, vin) => ({...tree, vin}))
    .filter(tree => !!tree.internal_key)
    .map(tree => ({
      internal_key: tree.internal_key,
      leaf_scripts: tree.leaf_scripts,
      root_hash: tree.root_hash,
      vin: tree.vin,
    }));

  return updatePsbt({
    musig2_participants: aggregates.map(keys => ({participant_keys: keys})),
    psbt: withUtxos.psbt,
    taproot_inputs: taproot,
  }).psbt;
};

// A PSBT is finalized and its transaction is extracted
const isSpendable = psbt => {
  const {transaction} = extractTransaction({psbt: finalizePsbt({psbt}).psbt});

  return !!transaction;
};

// A caller makes nonces for every session of a participant
const callerNonces = (psbt, signer) => {
  const key = participants[signer].public_key;

  const sessions = musig2Sessions({psbt}).sessions.filter(n => {
    return n.participant_keys.includes(key);
  });

  const nonces = sessions.map(session => generateNonce({
    message: hexAsBuffer(session.message),
    private_key: participants[signer].private_key,
    public_key: hexAsBuffer(key),
    random: randomBytes(32),
  }));

  const updated = updatePsbt({
    psbt,
    musig2_public_nonces: sessions.map((session, i) => ({
      aggregate_key: session.aggregate_key,
      leaf_hash: session.leaf_hash,
      participant_key: key,
      public_nonce: bufferAsHex(nonces[i].public_nonce),
      vin: session.vin,
    })),
  });

  return {psbt: updated.psbt, secrets: nonces.map(n => n.secret_nonce)};
};

// A caller signs every session of a participant with its secret nonces
const callerSign = (psbt, signer, secrets) => {
  const key = participants[signer].public_key;

  const sessions = musig2Sessions({psbt}).sessions.filter(n => {
    return n.participant_keys.includes(key);
  });

  return updatePsbt({
    psbt,
    musig2_partial_signatures: sessions.map((session, i) => {
      const nonces = session.participant_keys.map(participant => {
        return hexAsBuffer(session.public_nonces.find(n => {
          return n.participant_key === participant;
        }).public_nonce);
      });

      const {partial_signature} = partialSign({
        aggregate_nonce: aggregateNonces({public_nonces: nonces})
          .aggregate_nonce,
        message: hexAsBuffer(session.message),
        private_key: participants[signer].private_key,
        public_keys: session.participant_keys.map(hexAsBuffer),
        secret_nonce: secrets[i],
        tweaks: session.tweaks.map(n => ({
          is_xonly: n.is_xonly,
          tweak: hexAsBuffer(n.tweak),
        })),
      });

      return {
        aggregate_key: session.aggregate_key,
        leaf_hash: session.leaf_hash,
        partial_signature: bufferAsHex(partial_signature),
        participant_key: key,
        vin: session.vin,
      };
    }),
  }).psbt;
};

// Two inputs that each spend to the aggregate key of every participant
const twoInputs = () => psbtOf({
  aggregates: [allKeys],
  inputs: [
    {output_key: xOnlyOf(aggregateAll)},
    {internal_key: xOnlyOf(aggregateAll), scripts: []},
  ],
});

test('MuSig2 signs several inputs of a PSBT', () => {
  const psbt = twoInputs();

  const {sessions} = musig2Sessions({psbt});

  equal(sessions.map(n => n.vin).join(), '0,1', 'A session for each input');

  // Every participant signs both inputs in one call
  const signed = signPsbt({network, psbt, signing_keys: wifs});

  const inputs = decodePsbt({psbt: signed.psbt}).inputs;

  equal(inputs.every(n => !!n.taproot_key_spend_sig), true, 'Both signed');
  equal(isSpendable(signed.psbt), true, 'Both inputs are spendable');

  return;
});

test('MuSig2 callers and a last signer sign several inputs', () => {
  const first = callerNonces(twoInputs(), 0);
  const second = callerNonces(first.psbt, 1);

  equal(first.secrets.length, 2, 'A nonce for each input');

  // The last participant signs both inputs with deterministic nonces
  const last = signPsbt({network, psbt: second.psbt, signing_keys: [wifs[2]]});

  const signedFirst = callerSign(last.psbt, 0, first.secrets);
  const signedSecond = callerSign(signedFirst, 1, second.secrets);

  equal(isSpendable(signedSecond), true, 'Both inputs are spendable');

  return;
});

test('An input has sessions for its key spend and each of its leaves', () => {
  const psbt = psbtOf({
    aggregates: [allKeys],
    inputs: [{
      internal_key: xOnlyOf(aggregateAll),
      scripts: [
        checkSig(xOnlyOf(aggregateAll)),
        twoOfTwo(xOnlyOf(aggregateAll), xOnlyOf(single.public_key)),
      ],
    }],
  });

  const {sessions} = musig2Sessions({psbt});

  equal(sessions.length, 3, 'A key spend and two leaf sessions');
  equal(sessions.filter(n => !n.leaf_hash).length, 1, 'One key spend');
  equal(sessions.filter(n => n.is_internal_key).length, 1, 'Internal key');
  equal(new Set(sessions.map(n => n.leaf_hash)).size, 3, 'Separate leaves');

  // The key spend has the tweaked key, and leaves have the aggregate key
  const [keySpend] = sessions.filter(n => !n.leaf_hash);

  equal(keySpend.aggregate_key !== aggregateAll, true, 'Tweaked key');
  equal(!!keySpend.root_hash, true, 'Tweak commits to the script tree');

  sessions.filter(n => !!n.leaf_hash).forEach(n => {
    return equal(n.aggregate_key, aggregateAll, 'Leaf has aggregate key');
  });

  const signed = signPsbt({
    network,
    psbt,
    signing_keys: [...wifs, singleWif],
  });

  const [input] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(!!input.taproot_key_spend_sig, true, 'Key spend is signed');
  equal(input.taproot_script_signatures.length, 3, 'Leaf keys signed');
  equal(isSpendable(signed.psbt), true, 'Input is spendable');

  return;
});

test('An input has sessions for two different aggregate keys', () => {
  const psbt = psbtOf({
    aggregates: [allKeys, firstTwo],
    inputs: [{
      internal_key: unspendableKey,
      scripts: [
        checkSig(xOnlyOf(aggregateAll)),
        checkSig(xOnlyOf(aggregateTwo)),
      ],
    }],
  });

  const {sessions} = musig2Sessions({psbt});

  equal(sessions.length, 2, 'A session for each aggregate key');

  const counts = sessions.map(n => n.participant_keys.length).sort();

  equal(counts.join(), '2,3', 'Each session has its own participants');

  // The first two participants sign both sessions, the last signs one
  const firstTwoSigned = signPsbt({
    network,
    psbt,
    signing_keys: wifs.slice(0, 2),
  });

  const [partial] = decodePsbt({psbt: firstTwoSigned.psbt}).inputs;

  equal(partial.taproot_script_signatures.length, 1, 'Two of two signed');
  equal(isSpendable(firstTwoSigned.psbt), true, 'The two of two spends');

  const signed = signPsbt({network, psbt, signing_keys: wifs});

  const [input] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(input.taproot_script_signatures.length, 2, 'Both leaves signed');

  return;
});

test('An aggregate key signs as one key of a multi_a leaf', () => {
  const psbt = psbtOf({
    aggregates: [allKeys],
    inputs: [{
      internal_key: unspendableKey,
      scripts: [twoOfTwo(xOnlyOf(aggregateAll), xOnlyOf(single.public_key))],
    }],
  });

  // The aggregate key alone cannot spend the leaf
  const musig2Only = signPsbt({network, psbt, signing_keys: wifs});

  const [aggregated] = decodePsbt({psbt: musig2Only.psbt}).inputs;

  equal(aggregated.taproot_script_signatures.length, 1, 'Aggregate signed');

  throws(() => finalizePsbt({psbt: musig2Only.psbt}), 'Leaf needs both');

  // The other key of the leaf signs too, then the leaf is spendable
  const signed = signPsbt({
    network,
    psbt: musig2Only.psbt,
    signing_keys: [singleWif],
  });

  equal(isSpendable(signed.psbt), true, 'Leaf is spendable');

  return;
});

[
  [0x02, 'SIGHASH_NONE'],
  [0x03, 'SIGHASH_SINGLE'],
  [0x82, 'SIGHASH_NONE|SIGHASH_ANYONECANPAY'],
  [0x83, 'SIGHASH_SINGLE|SIGHASH_ANYONECANPAY'],
].forEach(([sighash, name]) => {
  return test(`MuSig2 signs with ${name}`, () => {
    const unsigned = psbtOf({
      aggregates: [allKeys],
      inputs: [{output_key: xOnlyOf(aggregateAll)}],
    });

    const {psbt} = updatePsbt({
      psbt: unsigned,
      additional_attributes: [{
        type: '03',
        value: bufferAsHex(from([sighash, 0, 0, 0])),
        vin: 0,
      }],
    });

    throws(
      () => signPsbt({network, psbt, signing_keys: wifs}),
      new Error('ExpectedAllowedSigHashTypeToSignInput'),
      'The sighash type has to be allowed'
    );

    const signed = signPsbt({
      network,
      psbt,
      allowed_sighash_types: [sighash],
      signing_keys: wifs,
    });

    const [input] = decodePsbt({psbt: signed.psbt}).inputs;

    equal(input.taproot_key_spend_sig_hash_type, sighash, 'Sighash type');
    equal(isSpendable(signed.psbt), true, 'Input is spendable');

    return;
  });
});

test('A sighash type is only checked for a session signed now', () => {
  const unsigned = psbtOf({
    aggregates: [allKeys],
    inputs: [{output_key: xOnlyOf(aggregateAll)}],
  });

  const {psbt} = updatePsbt({
    psbt: unsigned,
    additional_attributes: [{type: '03', value: '02000000', vin: 0}],
  });

  // Without the other nonces, one participant cannot sign yet
  const [wif] = wifs;

  const signed = signPsbt({network, psbt, signing_keys: [wif]});

  equal(signed.psbt, psbt, 'Nothing is signed, and nothing is checked');

  return;
});

test('A sighash type that taproot does not define is not signed', () => {
  const unsigned = psbtOf({
    aggregates: [allKeys],
    inputs: [{output_key: xOnlyOf(aggregateAll)}],
  });

  // BIP 341 defines no 0x04 sighash type
  const {psbt} = updatePsbt({
    psbt: unsigned,
    additional_attributes: [{type: '03', value: '04000000', vin: 0}],
  });

  throws(
    () => signPsbt({
      network,
      psbt,
      allowed_sighash_types: [0x04],
      signing_keys: wifs,
    }),
    new Error('UnsupportedSigHashTypeToSign'),
    'An undefined sighash type is not signed even when it is allowed'
  );

  return;
});

test('A repeated participant signing key is not signed', () => {
  const [participant] = participants;

  const keys = [participant, participant].map(n => n.public_key);

  const aggregate = aggregateOf([participant, participant]);

  const {output_key} = taprootCommitment({internal_key: xOnlyOf(aggregate)});

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens / 2}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const script = hexAsBuffer(`5120${output_key}`);

  const amount = hexAsBuffer('a086010000000000');

  // A PSBT from elsewhere can have a repeated participant
  const {psbt} = updatePsbt({
    additional_attributes: [
      {
        type: '01',
        value: bufferAsHex(concat([amount, from([script.length]), script])),
        vin: 0,
      },
      {type: `1a${aggregate}`, value: keys.join(''), vin: 0},
    ],
    psbt: unsigned.psbt,
    taproot_inputs: [{internal_key: xOnlyOf(aggregate), vin: 0}],
  });

  throws(
    () => signPsbt({network, psbt, signing_keys: [wifs[0]]}),
    new Error('UnsupportedRepeatedMusig2ParticipantKey'),
    'A repeated participant gives an error rather than no signature'
  );

  // Other signing keys sign the PSBT as before
  const signed = signPsbt({network, psbt, signing_keys: [singleWif]});

  equal(signed.psbt, psbt, 'Another key has nothing to sign');

  return;
});

test('A leaf with its aggregate signature gets no more MuSig2 rounds', () => {
  const aggregate = xOnlyOf(aggregateAll);
  const script = `20${aggregate}ac`;

  const leafHash = taprootLeafHash({script, version: leafVersion}).hash;

  const commitment = taprootCommitment({
    internal_key: unspendableKey,
    merkle_root: leafHash,
  });

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens / 2}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const output = hexAsBuffer(`5120${commitment.output_key}`);
  const amount = hexAsBuffer('a086010000000000');

  const controlBlock = bufferAsHex(concat([
    from([leafVersion | commitment.parity]),
    hexAsBuffer(unspendableKey),
  ]));

  const withUtxo = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: bufferAsHex(concat([amount, from([output.length]), output])),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  });

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: allKeys}],
    psbt: withUtxo.psbt,
    taproot_inputs: [{
      internal_key: unspendableKey,
      leaf_scripts: [{script, control_block: controlBlock}],
      vin: 0,
    }],
  });

  const signed = signPsbt({network, psbt, signing_keys: wifs});

  const [{taproot_script_signatures}] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(taproot_script_signatures.length, 1, 'The leaf is signed');

  // The aggregate signature is kept without the rounds that made it
  const aggregated = updatePsbt({
    psbt,
    taproot_inputs: [{script_signatures: taproot_script_signatures, vin: 0}],
  });

  const again = signPsbt({
    network,
    psbt: aggregated.psbt,
    signing_keys: wifs,
  });

  equal(again.psbt, aggregated.psbt, 'A signed leaf is not signed again');

  return;
});

test('SIGHASH_SINGLE without an output for its input is not signed', () => {
  const unsigned = psbtOf({
    aggregates: [allKeys],
    inputs: [
      {output_key: xOnlyOf(aggregateAll)},
      {output_key: xOnlyOf(aggregateAll)},
    ],
  });

  const {psbt} = updatePsbt({
    psbt: unsigned,
    additional_attributes: [{type: '03', value: '03000000', vin: 1}],
  });

  throws(
    () => signPsbt({
      network,
      psbt,
      allowed_sighash_types: [0x03],
      signing_keys: wifs,
    }),
    new Error('ExpectedOutputForInputSigningWithSigHashSingle'),
    'There is no output for the second input to sign'
  );

  throws(
    () => musig2Sessions({psbt}),
    new Error('ExpectedAllowedSigHashTypeToGetMusig2Sessions'),
    'SIGHASH_SINGLE has to be allowed'
  );

  throws(
    () => musig2Sessions({psbt, allowed_sighash_types: [0x03]}),
    new Error('ExpectedOutputForInputSigningWithSigHashSingle'),
    'A session needs an output for SIGHASH_SINGLE'
  );

  return;
});

test('Combined PSBTs with conflicting nonces fail cleanly', () => {
  const psbt = psbtOf({
    aggregates: [allKeys],
    inputs: [{output_key: xOnlyOf(aggregateAll)}],
  });

  // The first participant makes two different nonces in two PSBTs
  const firstTry = callerNonces(psbt, 0);
  const secondTry = callerNonces(psbt, 0);

  // The earliest PSBT's nonce is the one that is kept
  const combined = combinePsbts({psbts: [firstTry.psbt, secondTry.psbt]});

  const nonceOf = psbt => {
    const [input] = decodePsbt({psbt}).inputs;

    const [nonce] = input.musig2_public_nonces;

    return nonce.public_nonce;
  };

  equal(nonceOf(firstTry.psbt) !== nonceOf(secondTry.psbt), true, 'Differ');
  equal(nonceOf(combined.psbt), nonceOf(firstTry.psbt), 'Earliest is kept');

  const other = callerNonces(combined.psbt, 1);

  const last = signPsbt({network, psbt: other.psbt, signing_keys: [wifs[2]]});

  const withOther = callerSign(last.psbt, 1, other.secrets);

  // Signing with the secret of the nonce that was not kept is invalid
  const wrong = callerSign(withOther, 0, secondTry.secrets);

  throws(
    () => finalizePsbt({psbt: wrong}),
    new Error('ExpectedValidMusig2PartialSignature'),
    'The partial signature for the other nonce is rejected'
  );

  // The signer does not aggregate it into a bad signature either
  const notAggregated = signPsbt({network, psbt: wrong, signing_keys: []});

  equal(notAggregated.psbt, wrong, 'No signature is made');

  // Signing with the secret of the kept nonce works
  const right = callerSign(withOther, 0, firstTry.secrets);

  equal(isSpendable(right), true, 'The kept nonce signs');

  return;
});
