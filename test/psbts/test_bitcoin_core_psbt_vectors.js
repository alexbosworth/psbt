const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {combinePsbts} = require('./../../');
const {createPsbt} = require('./../../');
const {decodePsbt} = require('./../../');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {signPsbt} = require('./../../');
const vectors = require('./../fixtures/bitcoin_core_rpc_psbt.json');

const asHex = base64 => Buffer.from(base64, 'base64').toString('hex');
const isVersion2 = hex => hex.includes('01fb0402000000');

// The scripts of the regtest addresses that the creator vector pays to
const creatorScripts = {
  bcrt1qmpwzkuwsqc9snjvgdt4czhjsnywa5yjdqpxskv:
    '0014d85c2b71d0060b09c9886aeb815e50991dda124d',
  bcrt1qqzh2ngh97ru8dfvgma25d6r595wcwqy0cee4cc:
    '001400aea9a2e5f0f876a588df5546e8742d1d87008f',
};

// Run the tests
vectors.valid.forEach((psbt, i) => {
  const hex = asHex(psbt);

  return test(`Bitcoin Core valid PSBT ${i} is decoded`, () => {
    // PSBT version 2 is not supported
    if (isVersion2(hex)) {
      throws(() => decodePsbt({psbt: hex}), Error, 'Version 2 is rejected');

      return;
    }

    decodePsbt({psbt: hex});

    return;
  });
});

vectors.invalid.forEach((psbt, i) => {
  return test(`Bitcoin Core invalid PSBT ${i} is rejected`, () => {
    throws(() => decodePsbt({psbt: asHex(psbt)}), Error, 'Got error');

    return;
  });
});

vectors.invalid_with_msg.forEach(([psbt, msg]) => {
  return test(`Bitcoin Core rejects a PSBT: ${msg}`, () => {
    throws(() => decodePsbt({psbt: asHex(psbt)}), Error, 'Got error');

    return;
  });
});

vectors.creator.forEach(({inputs, outputs, result}) => {
  return test('Bitcoin Core creator vector is created', () => {
    const {psbt} = createPsbt({
      outputs: outputs.map(output => {
        const [[address, amount]] = Object.entries(output);

        return {
          script: creatorScripts[address],
          tokens: Math.round(amount * 1e8),
        };
      }),
      utxos: inputs.map(input => ({id: input.txid, vout: input.vout})),
    });

    equal(psbt, asHex(result), 'Got expected PSBT');

    return;
  });
});

vectors.signer.forEach(({privkeys, psbt, result}, i) => {
  return test(`Bitcoin Core signer vector ${i} is signed`, () => {
    const sign = () => {
      return signPsbt({
        network: 'regtest',
        psbt: asHex(psbt),
        signing_keys: privkeys,
      });
    };

    // A PSBT that Bitcoin Core does not sign is rejected here
    if (psbt === result) {
      throws(sign, Error, 'Inconsistent PSBT is rejected');

      return;
    }

    equal(sign().psbt, asHex(result), 'Got expected signed PSBT');

    return;
  });
});

vectors.combiner.forEach(({combine, result}, i) => {
  return test(`Bitcoin Core combiner vector ${i} is combined`, () => {
    const {psbt} = combinePsbts({psbts: combine.map(asHex)});

    equal(psbt, asHex(result), 'Got expected combined PSBT');

    return;
  });
});

vectors.finalizer.forEach(({finalize, result}) => {
  return test('Bitcoin Core finalizer vector is finalized', () => {
    const {psbt} = finalizePsbt({psbt: asHex(finalize)});

    equal(psbt, asHex(result), 'Got expected finalized PSBT');

    return;
  });
});

vectors.extractor.forEach(({extract, result}) => {
  return test('Bitcoin Core extractor vector is extracted', () => {
    const {transaction} = extractTransaction({psbt: asHex(extract)});

    equal(transaction, result, 'Got expected transaction');

    return;
  });
});
