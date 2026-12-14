const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');

const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');
const ref = require('./macros/reference');
const vectors = require('./../fixtures/bip373_psbts');

const anyoneCanPayAll = 0x81;
const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const leafVersion = 0xc0;
const network = 'bitcoin';
const singleWif = 'L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ';
const tokens = 100000;
const unspendable = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';
const xOnlyOf = key => key.slice(2);

const pks = vectors.participants.map(n => n.public_key.toLowerCase());
const wifs = vectors.participants.map(n => n.mainnet_wif);

const aggregate = bufferAsHex(ref.keyAgg(pks).point);
const fingerprint = ref.fingerprint(aggregate);

const single = bufferAsHex(from(pointFromScalar(
  decodeWif({network: 'btc', wif: singleWif}).private_key,
  true
)));

// A witness UTXO field value for an output script
const witnessUtxo = script => {
  const amount = Buffer.alloc(8);

  amount.writeBigUInt64LE(BigInt(tokens));

  const output = hexAsBuffer(script);

  return bufferAsHex(concat([amount, from([output.length]), output]));
};

// A taproot output with a single leaf
const leafOutput = ({internal_key, script}) => {
  const output = ref.taprootOutput({
    internal_key,
    root: ref.tapLeafHash(script, leafVersion),
  });

  return {
    control_block: bufferAsHex(concat([
      from([leafVersion | output.parity]),
      hexAsBuffer(internal_key),
    ])),
    script: output.script,
  };
};

// The child of the aggregate key along a path like m/1/2 with a chain code
const childOf = ({chain_code, path}) => ref.derive({
  chain_code,
  path: path.split('/').slice(1).map(Number),
  public_key: aggregate,
}).key;

// BIP 341: an ANYONECANPAY signature commits only to its own spent output,
// so a signer of such an input needs no other input's UTXO. MuSig2 rounds
// kept for another input that already has its signature can't change that.
test('Kept rounds of a signed leaf do not stop an ANYONECANPAY input', () => {
  const leafScript = `20${xOnlyOf(aggregate)}ac`;

  const musig = leafOutput({internal_key: unspendable, script: leafScript});
  const keySpend = ref.taprootOutput({internal_key: xOnlyOf(single)});
  const other = `0014${'33'.repeat(20)}`;

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens * 2}],
    utxos: [0, 1, 2].map(vout => ({vout, id: 'aa'.repeat(32)})),
  });

  const taprootInput = {
    internal_key: unspendable,
    leaf_scripts: [{
      control_block: musig.control_block,
      script: leafScript,
    }],
    vin: 0,
  };

  // The MuSig2 participants sign their leaf knowing every spent output
  const known = updatePsbt({
    additional_attributes: [musig.script, keySpend.script, other].map(
      (script, vin) => ({vin, type: '01', value: witnessUtxo(script)})
    ),
    psbt: unsigned.psbt,
  });

  const signed = signPsbt({
    network,
    psbt: updatePsbt({
      musig2_participants: [{participant_keys: pks}],
      psbt: known.psbt,
      taproot_inputs: [taprootInput],
    }).psbt,
    signing_keys: wifs,
  });

  const [leafInput] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(leafInput.taproot_script_signatures.length, 1, 'The leaf is signed');
  equal(leafInput.musig2_partial_signatures.length, 3, 'Rounds are kept');

  // The ANYONECANPAY signer doesn't know the third input's spent output
  const partial = updatePsbt({
    additional_attributes: [
      {type: '01', value: witnessUtxo(musig.script), vin: 0},
      {type: '01', value: witnessUtxo(keySpend.script), vin: 1},
      {type: '03', value: '81000000', vin: 1},
    ],
    psbt: unsigned.psbt,
  });

  const withLeaf = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    musig2_partial_signatures: leafInput.musig2_partial_signatures.map(n => {
      return {...n, vin: 0};
    }),
    musig2_public_nonces: leafInput.musig2_public_nonces.map(n => {
      return {...n, vin: 0};
    }),
    psbt: partial.psbt,
    taproot_inputs: [{
      ...taprootInput,
      script_signatures: leafInput.taproot_script_signatures,
    }],
  });

  const withKeySpend = updatePsbt({
    psbt: withLeaf.psbt,
    taproot_inputs: [{internal_key: xOnlyOf(single), vin: 1}],
  });

  const anyoneCanPay = signPsbt({
    network,
    allowed_sighash_types: [anyoneCanPayAll],
    psbt: withKeySpend.psbt,
    signing_keys: [singleWif],
  });

  const [, keySpendInput] = decodePsbt({psbt: anyoneCanPay.psbt}).inputs;

  equal(!!keySpendInput.taproot_key_spend_sig, true, 'The input is signed');

  // The ANYONECANPAY input is finalized without the other spent outputs
  const finalized = finalizePsbt({is_partial: true, psbt: anyoneCanPay.psbt});

  const [, second] = decodePsbt({psbt: finalized.psbt}).inputs;

  equal(!!second.final_scriptwitness, true, 'The key spend is finalized');

  return;
});

// BIP 371: a PSBT_IN_TAP_BIP32_DERIVATION and PSBT_OUT_TAP_BIP32_DERIVATION
// is for a key involved in that input or output, so a child of an aggregate
// key gets its origin only where it is the output, internal or a leaf key
test('Derived aggregate keys get origins only where they are used', () => {
  const chain = ref.musig2ChainCode;

  const children = ['m/0/0', 'm/0/1', 'm/0/2'].map(path => ({
    path,
    key: childOf({path, chain_code: chain}),
  }));

  const [spent, paid] = children;

  const unsigned = createPsbt({
    outputs: [{script: `5120${xOnlyOf(paid.key)}`, tokens: tokens / 2}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const withUtxo = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: witnessUtxo(`5120${xOnlyOf(spent.key)}`),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  });

  // Every derivation is supplied, including one that nothing uses
  const {psbt} = updatePsbt({
    bip32_derivations: children.map(n => ({
      fingerprint,
      path: n.path,
      public_key: n.key,
    })),
    musig2_participants: [{participant_keys: pks}],
    psbt: withUtxo.psbt,
  });

  const [input] = decodePsbt({psbt}).inputs;
  const [output] = decodePsbt({psbt}).outputs;

  const pathsOf = n => (n.bip32_derivations || []).map(n => n.path);

  deepEqual(pathsOf(input), [spent.path], 'The input has the spent child');
  deepEqual(pathsOf(output), [paid.path], 'The output has the paid child');

  return;
});

// BIP 174: key-value pairs are not ordered by meaning, and a combiner must
// give the same result in any order. BIP 373: the synthetic xpub of an
// aggregate key gives the chain code of its derivations, so with two global
// xpubs of the aggregate key, the one that derives the key origin is used.
test('Two global xpubs of an aggregate key sign in either order', () => {
  const chainCodes = ['11'.repeat(32), '22'.repeat(32)];
  const path = 'm/1/2';

  // The key is derived with the chain code of the second xpub
  const child = childOf({path, chain_code: chainCodes[1]});

  const xpubs = chainCodes.map(chainCode => {
    const xpub = ref.xpub({chain_code: chainCode, key: aggregate});

    return {type: `01${bufferAsHex(xpub)}`, value: fingerprint};
  });

  [xpubs, [...xpubs].reverse()].forEach(ordered => {
    const unsigned = createPsbt({
      outputs: [{script: `0014${'11'.repeat(20)}`, tokens: tokens / 2}],
      utxos: [{id: 'aa'.repeat(32), vout: 0}],
    });

    const withXpubs = updatePsbt({
      additional_attributes: [
        ...ordered,
        {type: '01', value: witnessUtxo(`5120${xOnlyOf(child)}`), vin: 0},
      ],
      psbt: unsigned.psbt,
    });

    const {psbt} = updatePsbt({
      bip32_derivations: [{fingerprint, path, public_key: child}],
      musig2_participants: [{participant_keys: pks}],
      psbt: withXpubs.psbt,
    });

    const signed = signPsbt({network, psbt, signing_keys: wifs});

    const [input] = decodePsbt({psbt: signed.psbt}).inputs;

    equal(!!input.taproot_key_spend_sig, true, 'The child key is signed');
  });

  return;
});
