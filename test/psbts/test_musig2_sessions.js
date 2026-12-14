const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {aggregateNonces} = require('./../../musig2');
const {createPsbt} = require('./../../');
const encodePsbt = require('./../../psbts/encode_psbt');
const {finalizePsbt} = require('./../../');
const {isValidPartialSignature} = require('./../../musig2');
const {musig2Sessions} = require('./../../');
const psbtSections = require('./../../psbts/psbt_sections');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const keys = vectors.participants.map(n => n.public_key.toLowerCase());
const leafHash = 'b11fedaa63a0956501a7308c93b5637371e7613d9b8ade1783d49e26c06cfa2c';

// Remove the key spend and script signatures of the input of a PSBT
const withoutSignatures = psbt => {
  const pairs = [];

  psbtSections({psbt}).sections.forEach((section, i) => {
    section
      .filter(({type}) => i !== 1 || (type[0] !== 0x13 && type[0] !== 0x14))
      .forEach(pair => pairs.push(pair));

    return pairs.push({separator: true});
  });

  return encodePsbt({pairs}).psbt;
};

// The sessions of each spend vector without its nonces and signatures
const tests = [
  {
    index: 0,
    msg: 'The session of an aggregate key that is the output key',
    result: {
      aggregate_key: vectors.aggregate_key,
      is_internal_key: false,
      public_key: vectors.aggregate_key.slice(2),
      tweaks: [],
    },
  },
  {
    index: 3,
    msg: 'The session of an aggregate key that is the internal key',
    result: {
      aggregate_key: '032967d2d020a9795da72b51be4f3fca25bb0e57e91c5b3e7a81abfa7232a34942',
      is_internal_key: true,
      public_key: '2967d2d020a9795da72b51be4f3fca25bb0e57e91c5b3e7a81abfa7232a34942',
      tweaks: [{
        is_xonly: true,
        tweak: '933428366584f806d8d7f8a4098da748d696b2257465f15d577616b032d39db4',
      }],
    },
  },
  {
    index: 6,
    msg: 'The session of an aggregate key that a leaf checks',
    result: {
      aggregate_key: vectors.aggregate_key,
      is_internal_key: false,
      leaf_hash: leafHash,
      public_key: vectors.aggregate_key.slice(2),
      tweaks: [],
    },
  },
  {
    index: 9,
    msg: 'The session of a key derived from an aggregate key',
    result: {
      aggregate_key: '02d0b226c6599f273874df8fe684ab6c3028081bee8a2cbed31a136f5865f6cfa4',
      is_internal_key: true,
      public_key: 'd0b226c6599f273874df8fe684ab6c3028081bee8a2cbed31a136f5865f6cfa4',
      tweaks: [
        {
          is_xonly: false,
          tweak: '540ce31f7dd35cd71ad1bc67a7e9e89ebabaf317d1bdbecb630630a645a7d082',
        },
        {
          is_xonly: false,
          tweak: '7ed55cb376e49b2ec1c8dff457734453ab2c376278f7b2836b8b7894e5b80fef',
        },
        {
          is_xonly: true,
          tweak: '60430e6cea034de5bb2d911ed9f57469c01214c3141c693a297d573cab45af7c',
        },
      ],
    },
  },
];

tests.forEach(({index, msg, result}) => {
  return test(msg, () => {
    const {sessions} = musig2Sessions({psbt: vectors.valid[index].psbt});

    const [session] = sessions;

    equal(sessions.length, 1, 'One session');

    const {message, ...rest} = session;

    equal(message.length, 64, 'Session has a message to sign');

    deepEqual(rest, {
      ...result,
      partial_signatures: [],
      participant_keys: keys,
      public_nonces: [],
      vin: 0,
    });

    return;
  });
});

// Bitcoin Core's partial signatures are valid for the sessions
tests.forEach(({index, msg}) => {
  return test(`${msg} verifies Bitcoin Core's partial signatures`, () => {
    const psbt = withoutSignatures(vectors.valid[index + 2].psbt);

    const [session] = musig2Sessions({psbt}).sessions;

    equal(session.public_nonces.length, 3, 'Session has every nonce');
    equal(session.partial_signatures.length, 3, 'Session has every signature');

    const nonceOf = key => session.public_nonces.find(n => {
      return n.participant_key === key;
    });

    const {aggregate_nonce} = aggregateNonces({
      public_nonces: keys.map(key => hexAsBuffer(nonceOf(key).public_nonce)),
    });

    session.partial_signatures.forEach(n => {
      const {is_valid} = isValidPartialSignature({
        aggregate_nonce,
        message: hexAsBuffer(session.message),
        partial_signature: hexAsBuffer(n.partial_signature),
        public_key: hexAsBuffer(n.participant_key),
        public_keys: keys.map(hexAsBuffer),
        public_nonce: hexAsBuffer(nonceOf(n.participant_key).public_nonce),
        tweaks: session.tweaks.map(tweak => ({
          is_xonly: tweak.is_xonly,
          tweak: hexAsBuffer(tweak.tweak),
        })),
      });

      equal(is_valid, true, 'Bitcoin Core partial signature is valid');

      return;
    });

    return;
  });
});

test('Sessions that have their signature are not returned', () => {
  // The vectors with every partial signature also have the signature
  [5, 8, 11].forEach(i => {
    const {sessions} = musig2Sessions({psbt: vectors.valid[i].psbt});

    deepEqual(sessions, [], 'A signed session has nothing left to sign');

    return;
  });

  return;
});

test('Final inputs and outputs have no sessions', () => {
  const {psbt} = finalizePsbt({psbt: vectors.valid[5].psbt});

  deepEqual(musig2Sessions({psbt}).sessions, [], 'A final input is signed');

  // Receiving to an aggregate key has nothing to sign
  [12, 13].forEach(i => {
    const {sessions} = musig2Sessions({psbt: vectors.valid[i].psbt});

    deepEqual(sessions, [], 'An output has no sessions');

    return;
  });

  return;
});

test('A taproot input without MuSig2 participants has no sessions', () => {
  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 50000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const script = hexAsBuffer(`5120${'22'.repeat(32)}`);

  // The input spends a taproot output with no MuSig2 fields
  const {psbt} = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: concat([
        hexAsBuffer('a086010000000000'),
        from([script.length]),
        script,
      ]).toString('hex'),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  });

  deepEqual(musig2Sessions({psbt}).sessions, [], 'No MuSig2 sessions');

  return;
});

test('An input without the output that it spends has no sessions', () => {
  const psbt = '70736274ff01005202000000015686dff400165f4e040a5855f658093472c9bcf8108b272a5d31f181f7b4ffb10100000000fdffffff0118ddf50500000000160014c9123e06e8d7f0966c5d1cd0f933002d4eb757cd00000000000000';

  deepEqual(musig2Sessions({psbt}).sessions, [], 'No spent output');

  return;
});

test('A session message needs the outputs that every input spends', () => {
  const twoInputs = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 90000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}, {id: 'bb'.repeat(32), vout: 0}],
  });

  const tokens = hexAsBuffer('a086010000000000');
  const script = hexAsBuffer(`5120${vectors.aggregate_key.slice(2)}`);

  const withUtxo = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: concat([tokens, from([script.length]), script]).toString('hex'),
      vin: 0,
    }],
    psbt: twoInputs.psbt,
  });

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: keys}],
    psbt: withUtxo.psbt,
  });

  throws(
    () => musig2Sessions({psbt}),
    new Error('ExpectedSpentOutputsOfInputsToHashTaprootSignature'),
    'The message commits to the amount of every input'
  );

  return;
});

test('A session message signs the sighash type of its input', () => {
  const [unsigned] = musig2Sessions({psbt: vectors.valid[0].psbt}).sessions;

  const {psbt} = updatePsbt({
    psbt: vectors.valid[0].psbt,
    sighashes: [{
      id: 'b1ffb4f781f1315d2a278b10f8bcc972340958f655580a044e5f1600f4df8656',
      sighash: 0x81,
      vout: 1,
    }],
  });

  throws(
    () => musig2Sessions({psbt}),
    new Error('ExpectedAllowedSigHashTypeToGetMusig2Sessions'),
    'The sighash type has to be allowed'
  );

  const [session] = musig2Sessions({
    psbt,
    allowed_sighash_types: [0x81],
  }).sessions;

  equal(session.message !== unsigned.message, true, 'Sighash type is signed');

  return;
});

test('A sighash type that taproot does not define has no session', () => {
  // BIP 341 defines no 0x04, 0x80 or 0xff sighash type
  [0x04, 0x80, 0xff].forEach(type => {
    const {psbt} = updatePsbt({
      additional_attributes: [{
        type: '03',
        value: Buffer.from([type, 0, 0, 0]).toString('hex'),
        vin: 0,
      }],
      psbt: vectors.valid[0].psbt,
    });

    throws(
      () => musig2Sessions({psbt, allowed_sighash_types: [type]}),
      new Error('UnsupportedSigHashTypeToGetMusig2Sessions'),
      'An undefined sighash type gives no message to sign'
    );
  });

  return;
});

test('Allowed sighash types are an array', () => {
  throws(
    () => musig2Sessions({
      allowed_sighash_types: 0x81,
      psbt: vectors.valid[0].psbt,
    }),
    new Error('ExpectedArrayOfAllowedSigHashTypesToGetMusig2Sessions'),
    'Allowed sighash types are an array'
  );

  return;
});

test('Sessions are only given within the maximum fee rate', () => {
  const {psbt} = vectors.valid[0];

  throws(
    () => musig2Sessions({psbt, max_fee_tokens_per_vbyte: 0}),
    new Error('ExpectedFeeRateWithinMaxFeeRate'),
    'The fee rate is checked'
  );

  throws(
    () => musig2Sessions({psbt, max_fee_tokens_per_vbyte: -1}),
    new Error('ExpectedNonNegativeMaxFeeRate'),
    'The maximum fee rate is checked'
  );

  const {sessions} = musig2Sessions({psbt, max_fee_tokens_per_vbyte: 1e3});

  equal(!!sessions.length, true, 'Sessions within the maximum fee rate');

  return;
});
