const {equal} = require('node:assert').strict;
const {throws} = require('node:assert').strict;
const test = require('node:test');

const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const ref = require('./macros/reference');
const scenarios = require('./macros/scenarios');

const {aggregate} = scenarios;
const {fundedPsbt} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {pks} = scenarios;
const {value} = scenarios;
const {xOnlyOf} = scenarios;

const anyoneCanPayAll = 0x81;
const {from} = Buffer;
const hex = n => `0x${n.toString(16).padStart(2, '0')}`;
const hexAsBuffer = hex => from(hex, 'hex');
const network = 'regtest';
const wifs = keys.map(n => n.wif);

// The aggregate key is the internal key of an output without scripts
const output = ref.taprootOutput({internal_key: xOnlyOf(aggregate)});

// A single key taproot output next to the MuSig2 output
const single = ref.keyPair('single taproot key');
const singleOutput = ref.taprootOutput({
  internal_key: xOnlyOf(single.public_key),
});

// A version 0 witness output of a key, of which no UTXO is given
const other = ref.keyPair('other input');
const otherHash = ref.hash160(hexAsBuffer(other.public_key)).toString('hex');
const p2wpkh = `0014${otherHash}`;

// A 4 byte little endian sighash type field value
const sigHashField = type => `${type.toString(16).padStart(2, '0')}000000`;

// A PSBT spending the MuSig2 output and a P2WPKH output with no known UTXO
const partlyKnown = sighash => {
  const funded = fundedPsbt({
    spends: [{value, script: output.script}, {value, script: p2wpkh}],
  });

  const tx = ref.parseTx(decodePsbt({psbt: funded.psbt}).unsigned_transaction);

  const unsigned = createPsbt({
    outputs: tx.outputs.map(n => ({script: n.script, tokens: n.value})),
    utxos: tx.inputs.map(n => ({id: n.id, vout: n.vout})),
  });

  const amount = Buffer.alloc(8);

  amount.writeBigUInt64LE(BigInt(value));

  // Only the UTXO of the MuSig2 input is known
  const utxo = Buffer.concat([
    amount,
    from([output.script.length / 2]),
    hexAsBuffer(output.script),
  ]).toString('hex');

  const {psbt} = updatePsbt({
    additional_attributes: [
      {type: '01', value: utxo, vin: 0},
      {type: '03', value: sigHashField(sighash), vin: 0},
    ],
    musig2_participants: [{participant_keys: pks}],
    psbt: unsigned.psbt,
  });

  return {psbt, prevouts: funded.prevouts};
};

// BIP 341: each input's signature commits to the parts of the transaction
// that its own hash type selects, so NONE, SINGLE and ANYONECANPAY inputs
// next to a MuSig2 input don't change the MuSig2 signature, and the reverse
[
  [undefined, 0x82],
  [undefined, 0x83],
  [0x81, undefined],
  [0x83, 0x02],
  [0x02, 0x81],
  [0x82, 0x03],
].forEach(([musig2Type, singleType]) => {
  const name = n => n === undefined ? 'default' : hex(n);
  const types = `${name(musig2Type)} and ${name(singleType)}`;

  test(`MuSig2 and single key inputs sign with ${types}`, () => {
    const funded = fundedPsbt({
      outputs: [output, singleOutput].map(() => ({
        script: flows.changeScript,
        value: value - flows.fee,
      })),
      spends: [
        {value, script: output.script},
        {value, script: singleOutput.script},
      ],
    });

    const tx = decodePsbt({psbt: funded.psbt}).unsigned_transaction;
    const spent = ref.parseTx(tx).inputs;

    const sighashes = [musig2Type, singleType]
      .map((sighash, vin) => ({sighash, id: spent[vin].id, vout: vin}))
      .filter(n => n.sighash !== undefined);

    const {psbt} = updatePsbt({
      sighashes,
      musig2_participants: [{participant_keys: pks}],
      psbt: funded.psbt,
    });

    const signed = signPsbt({
      network,
      psbt,
      allowed_sighash_types: sighashes.map(n => n.sighash),
      signing_keys: [...wifs, single.wif],
    });

    const finalized = finalizePsbt({psbt: signed.psbt});
    const witnesses = flows.finalWitnesses(finalized.psbt);

    [output, singleOutput].forEach((spending, vin) => {
      equal(flows.isValidSignature({
        psbt,
        vin,
        prevouts: funded.prevouts,
        public_key: spending.output_key,
        signature: witnesses[vin][0],
      }), true, `Valid signature of input ${vin}`);
    });

    return;
  });
});

// BIP 341: an ANYONECANPAY message commits only to the input's own spent
// output, so the session of such an input needs no other input's UTXO
test('An ANYONECANPAY session needs only its own UTXO', () => {
  const spend = partlyKnown(anyoneCanPayAll);

  const [session] = musig2Sessions({
    allowed_sighash_types: [anyoneCanPayAll],
    psbt: spend.psbt,
  }).sessions;

  equal(session.message, ref.sigHash({
    hash_type: anyoneCanPayAll,
    prevouts: spend.prevouts,
    transaction: decodePsbt({psbt: spend.psbt}).unsigned_transaction,
    vin: 0,
  }), 'BIP 341 message');

  return;
});

// BIP 174 Signer: a signer may check the fee before signing. A maximum fee
// rate can't be checked without the amount of every input, and an
// ANYONECANPAY signature doesn't commit to the other amounts, so sessions
// are refused just as signing is
test('A maximum fee rate without every UTXO gives no sessions', () => {
  const spend = partlyKnown(anyoneCanPayAll);

  const args = {
    allowed_sighash_types: [anyoneCanPayAll],
    max_fee_tokens_per_vbyte: 10,
    psbt: spend.psbt,
  };

  throws(() => signPsbt({...args, network, signing_keys: wifs}), {
    message: 'ExpectedUtxoOfEveryInputToCheckMaxFeeRate',
  }, 'Signing is refused');

  throws(() => musig2Sessions(args), {
    message: 'ExpectedUtxoOfEveryInputToCheckMaxFeeRate',
  }, 'Sessions are refused the same way');

  return;
});

// BIP 174 Signer: the fee can be checked before signing, and outputs can't
// spend more than the inputs
test('Sessions of a transaction spending more than its inputs fail', () => {
  const funded = fundedPsbt({
    outputs: [{script: flows.changeScript, value: value + 1}],
    spends: [{value, script: output.script}],
  });

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: pks}],
    psbt: funded.psbt,
  });

  throws(() => signPsbt({psbt, network, signing_keys: wifs}), {
    message: 'ExpectedSpentTokensToCoverOutputTokens',
  }, 'Signing is refused');

  throws(() => musig2Sessions({psbt}), {
    message: 'ExpectedSpentTokensToCoverOutputTokens',
  }, 'Sessions are refused the same way');

  return;
});

// BIP 327 NonceAgg: fail and blame signer i for an invalid pubnonce, so that
// honest signers can assign blame (identifiable aborts). A signer that signs
// with the nonces of the others blames the participant whose nonce it is.
[0, 1, 2].forEach(bad => {
  test(`An invalid nonce of participant ${bad} blames the participant`, () => {
    const funded = fundedPsbt({spends: [{value, script: output.script}]});

    const updated = updatePsbt({
      musig2_participants: [{participant_keys: pks}],
      psbt: funded.psbt,
    });

    const [session] = musig2Sessions({psbt: updated.psbt}).sessions;

    const {public_nonce} = ref.nonceGen();

    // The first half of the nonce has an x coordinate that is not on the curve
    const invalidNonce = `02${'00'.repeat(32)}${public_nonce.slice(66)}`;

    const {psbt} = updatePsbt({
      musig2_public_nonces: [{
        aggregate_key: session.aggregate_key,
        participant_key: keys[bad].public_key,
        public_nonce: invalidNonce,
        vin: 0,
      }],
      psbt: updated.psbt,
    });

    // The other participants sign with the nonce that is there
    const signers = keys.filter((n, i) => i !== bad).map(n => n.wif);

    throws(() => signPsbt({psbt, network, signing_keys: signers}), err => {
      equal(err.message, 'ExpectedValidMusig2PublicNonce', 'Invalid nonce');

      equal(
        (err.cause || {}).participant_key,
        keys[bad].public_key,
        'The participant with the invalid nonce is blamed'
      );

      return true;
    });

    equal(inputOf(psbt).musig2_partial_signatures, undefined, 'Not signed');

    return;
  });
});
