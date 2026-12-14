const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const encodePsbt = require('./../../psbts/encode_psbt');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const psbtSections = require('./../../psbts/psbt_sections');
const {signPsbt} = require('./../../');
const {taprootCommitment} = require('./../../utxos');
const {taprootLeafHash} = require('./../../utxos');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const leafVersion = 0xc0;
const musig2Keys = vectors.participants.map(n => n.mainnet_wif);
const network = 'bitcoin';
const singleKey = 'L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ';

// An output that a single key spends by key, or the aggregate key by a leaf
const {private_key} = decodeWif({network: 'btc', wif: singleKey});

const internalKey = from(pointFromScalar(private_key, true)).subarray(1);

const script = `20${vectors.aggregate_key.slice(2)}ac`;

const {hash} = taprootLeafHash({script, version: leafVersion});

const commitment = taprootCommitment({
  internal_key: internalKey.toString('hex'),
  merkle_root: hash,
});

const controlBlock = concat([
  from([leafVersion | commitment.parity]),
  internalKey,
]);

const outputScript = `5120${commitment.output_key}`;

const unsigned = createPsbt({
  outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 90000}],
  utxos: [{id: 'aa'.repeat(32), vout: 0}],
}).psbt;

const tokens = hexAsBuffer('a086010000000000');

const updated = updatePsbt({
  additional_attributes: [{
    type: '01',
    value: concat([tokens, from([34]), hexAsBuffer(outputScript)])
      .toString('hex'),
    vin: 0,
  }],
  psbt: unsigned,
}).psbt;

const psbt = updatePsbt({
  musig2_participants: [{
    participant_keys: vectors.participants.map(n => n.public_key),
  }],
  psbt: updated,
  taproot_inputs: [{
    internal_key: internalKey.toString('hex'),
    leaf_scripts: [{control_block: controlBlock.toString('hex'), script}],
    vin: 0,
  }],
}).psbt;

// Remove the script signature and make a partial signature invalid
const withInvalidPartial = signed => {
  const pairs = [];
  let isChanged = false;

  psbtSections({psbt: signed}).sections.forEach((section, i) => {
    section.forEach(pair => {
      const type = pair.type[0];

      if (i === 1 && type === 0x14) {
        return;
      }

      if (i !== 1 || type !== 0x1c || isChanged) {
        return pairs.push(pair);
      }

      const value = from(pair.value);

      value[31] ^= 1;

      isChanged = true;

      return pairs.push({value, type: pair.type});
    });

    return pairs.push({separator: true});
  });

  return encodePsbt({pairs}).psbt;
};

test('A MuSig2 leaf spend is signed and finalized', () => {
  const signed = signPsbt({network, psbt, signing_keys: musig2Keys});

  const [input] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(input.taproot_script_signatures.length, 1, 'Leaf is signed');

  const {transaction} = extractTransaction({
    psbt: finalizePsbt({psbt: signed.psbt}).psbt,
  });

  equal(!!transaction, true, 'Transaction is extracted');

  return;
});

test('An invalid MuSig2 partial signature stops finalizing', () => {
  const signed = signPsbt({network, psbt, signing_keys: musig2Keys});

  const invalid = withInvalidPartial(signed.psbt);

  throws(
    () => finalizePsbt({psbt: invalid}),
    new Error('ExpectedValidMusig2PartialSignature'),
    'The MuSig2 error explains why the input cannot be finalized'
  );

  // The participant whose partial signature is invalid is blamed
  const blamed = (() => {
    try {
      return finalizePsbt({psbt: invalid});
    } catch (err) {
      return err.cause.participant_key;
    }
  })();

  const keys = vectors.participants.map(n => n.public_key);

  equal(keys.includes(blamed), true, 'A participant is blamed');

  equal(finalizePsbt({is_partial: true, psbt: invalid}).psbt, invalid);

  return;
});

test('An invalid partial signature does not stop a valid key spend', () => {
  const signed = signPsbt({network, psbt, signing_keys: musig2Keys});

  const invalid = withInvalidPartial(signed.psbt);

  // The single key signs a key spend, which spends the input on its own
  const keySpend = signPsbt({
    network,
    psbt: invalid,
    signing_keys: [singleKey],
  });

  const [input] = decodePsbt({psbt: keySpend.psbt}).inputs;

  equal(!!input.taproot_key_spend_sig, true, 'Input has a key spend');

  const {transaction} = extractTransaction({
    psbt: finalizePsbt({psbt: keySpend.psbt}).psbt,
  });

  equal(!!transaction, true, 'Key spend is finalized');

  return;
});

test('A MuSig2 session that cannot be hashed explains the failure', () => {
  // A second input whose spent output is not known
  const twoInputs = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 90000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}, {id: 'bb'.repeat(32), vout: 0}],
  }).psbt;

  const withUtxo = updatePsbt({
    additional_attributes: [
      {
        type: '01',
        value: concat([tokens, from([34]), hexAsBuffer(outputScript)])
          .toString('hex'),
        vin: 0,
      },
      {type: '03', value: '81000000', vin: 0},
    ],
    psbt: twoInputs,
  }).psbt;

  const withFields = updatePsbt({
    musig2_participants: [{
      participant_keys: vectors.participants.map(n => n.public_key),
    }],
    psbt: withUtxo,
    taproot_inputs: [{
      internal_key: internalKey.toString('hex'),
      leaf_scripts: [{control_block: controlBlock.toString('hex'), script}],
      vin: 0,
    }],
  }).psbt;

  // Signing only this input does not need the other spent output
  const signed = signPsbt({
    network,
    allowed_sighash_types: [0x81],
    psbt: withFields,
    signing_keys: musig2Keys,
  });

  // Without its script signature, the partial signatures are aggregated
  const [input] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(input.musig2_partial_signatures.length, 3, 'Every key signed');

  const pairs = [];

  // The input is changed to sign every input, which needs every amount
  psbtSections({psbt: signed.psbt}).sections.forEach((section, i) => {
    section
      .filter(pair => i !== 1 || pair.type[0] !== 0x14)
      .map(pair => {
        if (i !== 1 || pair.type[0] !== 0x03) {
          return pair;
        }

        return {type: pair.type, value: hexAsBuffer('01000000')};
      })
      .forEach(pair => pairs.push(pair));

    return pairs.push({separator: true});
  });

  const {psbt: allInputs} = encodePsbt({pairs});

  throws(
    () => finalizePsbt({psbt: allInputs}),
    new Error('ExpectedSpentOutputsOfInputsToHashTaprootSignature'),
    'The MuSig2 error explains why the input cannot be finalized'
  );

  return;
});
