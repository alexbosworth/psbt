const {equal} = require('node:assert').strict;
const test = require('node:test');

const {scriptAsScriptElements} = require('@alexbosworth/blockchain');

const legacySignatureHash = require('./../../sighash/legacy_signature_hash');
const legacyTx = require('./../../transactions/legacy_transaction_components');
const transactionParts = require('./../../sighash/transaction_parts');
const vectors = require('./../fixtures/bitcoin_core_sighash.json');

const opCodeSeparator = 171;
const vectorLength = 5;

// Script codes with OP_CODESEPARATOR are not signed here
const hasCodeSeparator = script => {
  const {elements} = scriptAsScriptElements({script});

  return !elements || elements.includes(opCodeSeparator);
};

// Run the tests
vectors.filter(n => n.length === vectorLength).forEach((vector, i) => {
  const [transaction, script, vin, hashType, expected] = vector;

  // Exit early when the script code has a code separator
  if (hasCodeSeparator(script)) {
    return;
  }

  return test(`Bitcoin Core signature hash vector ${i} is hashed`, () => {
    const parts = transactionParts({transaction: legacyTx({transaction})});

    const {hash} = legacySignatureHash({
      parts,
      script,
      vin,
      sighash: hashType >>> 0,
    });

    equal(Buffer.from(hash).reverse().toString('hex'), expected, 'Hashed');

    return;
  });
});
