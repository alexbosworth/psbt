const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const flows = require('./macros/flows');
const {musig2Sessions} = require('./../../');
const ref = require('./macros/reference');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const leafVersion = 0xc0;
const network = 'bitcoin';
const singleWif = 'L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ';
const tokens = 100000;
const xOnlyOf = key => key.slice(2);

const pks = vectors.participants.map(n => n.public_key.toLowerCase());
const wifs = vectors.participants.map(n => n.mainnet_wif);

const aggregate = bufferAsHex(ref.keyAgg(pks).point);

const single = bufferAsHex(from(pointFromScalar(
  decodeWif({network: 'btc', wif: singleWif}).private_key,
  true
)));

const musigOutput = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});
const singleOutput = ref.taprootOutput({internal_key: xOnlyOf(single)});
const otherScript = `0014${'33'.repeat(20)}`;

// A witness UTXO field value for an output script
const witnessUtxo = script => {
  const amount = Buffer.alloc(8);
  const output = hexAsBuffer(script);

  amount.writeBigUInt64LE(BigInt(tokens));

  return bufferAsHex(concat([amount, from([output.length]), output]));
};

// Input 0 is a MuSig2 key spend, input 1 a key spend of a single key, and
// input 2 is someone else's input, with its spent output known or not
const threeInputs = ({is_third_known, sighash}) => {
  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens * 2}],
    utxos: [0, 1, 2].map(vout => ({vout, id: 'aa'.repeat(32)})),
  });

  const scripts = [musigOutput.script, singleOutput.script, otherScript];

  const known = is_third_known ? scripts : scripts.slice(0, 2);

  const utxos = known.map((script, vin) => {
    return {vin, type: '01', value: witnessUtxo(script)};
  });

  const sighashes = sighash === undefined ? [] : [{
    type: '03',
    value: bufferAsHex(from([sighash, 0, 0, 0])),
    vin: 1,
  }];

  const withUtxos = updatePsbt({
    additional_attributes: [...utxos, ...sighashes],
    psbt: unsigned.psbt,
  });

  return updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: withUtxos.psbt,
    taproot_inputs: [{internal_key: xOnlyOf(single), vin: 1}],
  }).psbt;
};

// The MuSig2 rounds of input 0, made where every spent output is known
const rounds = (() => {
  const signed = signPsbt({
    network,
    psbt: threeInputs({is_third_known: true}),
    signing_keys: wifs,
  });

  const [input] = decodePsbt({psbt: signed.psbt}).inputs;

  return {
    musig2_partial_signatures: input.musig2_partial_signatures.map(n => {
      return {...n, vin: 0};
    }),
    musig2_public_nonces: input.musig2_public_nonces.map(n => {
      return {...n, vin: 0};
    }),
  };
})();

// BIP 341: an ANYONECANPAY signature commits only to its own spent output.
// BIP 373: a signer may aggregate partial signatures, so a session that it
// can't hash is left for later, not a reason to refuse to sign its input.
test('A session left to aggregate does not stop an ANYONECANPAY input', () => {
  const psbt = updatePsbt({
    ...rounds,
    psbt: threeInputs({is_third_known: false, sighash: 0x81}),
  }).psbt;

  const signed = signPsbt({
    network,
    psbt,
    allowed_sighash_types: [0x81],
    signing_keys: [singleWif],
  });

  const [musig, input] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(!!input.taproot_key_spend_sig, true, 'The input is signed');
  equal(musig.taproot_key_spend_sig, undefined, 'Left to aggregate later');

  return;
});

// BIP 174 Input Finalizer: a signature that doesn't match the input's
// sighash type fails that input, which partial finalizing leaves alone
// while it finalizes the other inputs
test('A sighash mismatch on one input leaves others to finalize', () => {
  const signed = signPsbt({
    network,
    psbt: threeInputs({is_third_known: true}),
    signing_keys: [singleWif],
  });

  const withRounds = updatePsbt({...rounds, psbt: signed.psbt});

  // Input 1 says ANYONECANPAY, but its signature uses the default type
  const psbt = flows.withRawPair({
    psbt: withRounds.psbt,
    type: '03',
    value: '81000000',
    vin: 1,
  });

  throws(
    () => finalizePsbt({psbt}),
    new Error('UnexpectedSigHashTypeForInputSignature'),
    'The mismatched input is not finalized'
  );

  const finalized = finalizePsbt({psbt, is_partial: true});

  const [musig, input] = decodePsbt({psbt: finalized.psbt}).inputs;
  const [, before] = decodePsbt({psbt}).inputs;

  equal(!!musig.final_scriptwitness, true, 'The MuSig2 input is finalized');
  deepEqual(input, before, 'The mismatched input is left as it is');

  return;
});

// BIP 174 Input Finalizer: an input is finalized when it has enough data to
// pass validation. Partial finalizing leaves an input without enough as it
// is, so an aggregated leaf signature isn't added to an unspendable input.
test('An input that cannot be finalized is left as it is', () => {
  const other = xOnlyOf(single);

  // Both the aggregate key and another key have to sign the leaf
  const script = `20${xOnlyOf(aggregate)}ac20${other}ba529c`;
  const internalKey = xOnlyOf(single);

  const leafHash = ref.tapLeafHash(script, leafVersion);

  const output = ref.taprootOutput({
    internal_key: internalKey,
    root: leafHash,
  });

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens / 2}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const withUtxo = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: witnessUtxo(output.script),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  });

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: withUtxo.psbt,
    taproot_inputs: [{
      internal_key: internalKey,
      leaf_scripts: [{
        script,
        control_block: bufferAsHex(concat([
          from([leafVersion | output.parity]),
          hexAsBuffer(internalKey),
        ])),
      }],
      vin: 0,
    }],
  });

  // The MuSig2 participants sign, but the other key does not
  const withPartials = signPsbt({network, psbt, signing_keys: wifs});

  // Without its aggregated signature, the leaf still has its rounds
  const [signed] = decodePsbt({psbt: withPartials.psbt}).inputs;

  const partial = updatePsbt({
    musig2_partial_signatures: signed.musig2_partial_signatures.map(n => {
      return {...n, vin: 0};
    }),
    musig2_public_nonces: signed.musig2_public_nonces.map(n => {
      return {...n, vin: 0};
    }),
    psbt,
  });

  const finalized = finalizePsbt({is_partial: true, psbt: partial.psbt});

  equal(finalized.psbt, partial.psbt, 'The input is left as it is');

  return;
});

// BIP 373: the participant key of a public nonce or partial signature is one
// of the participants of the aggregate key, so a field of another key is not
// part of the session
test('Fields of a key that is not a participant are not in a session', () => {
  const [nonce] = rounds.musig2_public_nonces;
  const [signature] = rounds.musig2_partial_signatures;

  const psbt = updatePsbt({
    musig2_partial_signatures: [{...signature, participant_key: single}],
    musig2_public_nonces: [{...nonce, participant_key: single}],
    psbt: updatePsbt({
      musig2_partial_signatures: rounds.musig2_partial_signatures.slice(1),
      musig2_public_nonces: rounds.musig2_public_nonces,
      psbt: threeInputs({is_third_known: true}),
    }).psbt,
  }).psbt;

  const [session] = musig2Sessions({psbt}).sessions;

  const keysOf = list => list.map(n => n.participant_key).sort();

  deepEqual(keysOf(session.public_nonces), [...pks].sort(), 'Nonces');
  deepEqual(
    keysOf(session.partial_signatures),
    keysOf(rounds.musig2_partial_signatures.slice(1)),
    'Partial signatures are of participants'
  );

  return;
});

// BIP 341: a signature with a sighash type that it doesn't define fails, so
// partial signatures that another signer made for such a type are not
// aggregated into a final witness that could never be extracted
test('Partial signatures of an undefined sighash type do not finalize', () => {
  const signers = [1, 2].map(n => ref.keyPair(n));
  const keys = ref.keySort(signers.map(n => n.public_key));

  const internalKey = xOnlyOf(bufferAsHex(ref.keyAgg(keys).point));
  const output = ref.taprootOutput({internal_key: internalKey});
  const prevouts = [{script: output.script, value: tokens}];

  const funding = ref.serializeTx({
    inputs: [{id: 'ab'.repeat(32), vout: 0}],
    outputs: prevouts,
  });

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens / 2}],
    utxos: [{id: ref.txId(funding), vout: 0}],
  });

  // BIP 341 defines no 0x04 sighash type
  const withType = updatePsbt({
    additional_attributes: [{type: '03', value: '04000000', vin: 0}],
    psbt: unsigned.psbt,
    transactions: [funding],
  });

  const withKeys = updatePsbt({
    musig2_participants: [{participant_keys: keys}],
    psbt: withType.psbt,
    taproot_inputs: [{internal_key: internalKey, vin: 0}],
  });

  // Other software signs the message of the undefined sighash type
  const tweaks = [{is_xonly: true, tweak: output.tweak}];
  const fieldKey = bufferAsHex(ref.keyAgg(keys, tweaks).point);
  const secrets = signers.map(() => ref.nonceGen());
  const nonces = secrets.map(n => n.public_nonce);

  const message = ref.sigHash({
    prevouts,
    hash_type: 0x04,
    transaction: decodePsbt({psbt: withKeys.psbt}).unsigned_transaction,
    vin: 0,
  });

  const {psbt} = updatePsbt({
    musig2_partial_signatures: signers.map((signer, i) => ({
      aggregate_key: fieldKey,
      participant_key: signer.public_key,
      partial_signature: ref.sign({
        keys,
        message,
        nonces,
        tweaks,
        private_key: signer.private_key,
        secret: secrets[i],
      }),
      vin: 0,
    })),
    musig2_public_nonces: signers.map((signer, i) => ({
      aggregate_key: fieldKey,
      participant_key: signer.public_key,
      public_nonce: nonces[i],
      vin: 0,
    })),
    psbt: withKeys.psbt,
  });

  throws(
    () => finalizePsbt({psbt}),
    new Error('UnsupportedSigHashTypeToFinalizeInput'),
    'An undefined sighash type is not finalized'
  );

  const partial = finalizePsbt({psbt, is_partial: true});

  equal(partial.psbt, psbt, 'The input is left as it is');

  return;
});
