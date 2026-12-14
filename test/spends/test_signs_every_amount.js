const {equal} = require('node:assert').strict;
const test = require('node:test');

const {signSchnorr} = require('tiny-secp256k1');
const {xOnlyPointFromScalar} = require('tiny-secp256k1');

const legacyTx = require('./../../transactions/legacy_transaction_components');
const signsEveryAmount = require('./../../spends/signs_every_amount');
const {taprootSharedHashes} = require('./../../sighash');
const {taprootSignatureHash} = require('./../../sighash');
const {transactionParts} = require('./../../sighash');

const bufferAsHex = buffer => Buffer.from(buffer).toString('hex');
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const privateKey = Buffer.alloc(32, 1);

// A transaction spending two outputs to one output
const twoInputs = '020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000';

const outputKey = bufferAsHex(xOnlyPointFromScalar(privateKey));

const spent = [
  {script: `5120${outputKey}`, tokens: 100000},
  {script: `5120${outputKey}`, tokens: 100000},
];

const parts = transactionParts({
  transaction: legacyTx({transaction: twoInputs}),
});

const hashes = taprootSharedHashes({parts, spent});

// A key spend signature of an input with a sighash type
const keySpendSig = ({sighash, vin}) => {
  const {hash} = taprootSignatureHash({
    hashes,
    parts,
    sighash,
    vin,
    spent: spent[vin],
  });

  const signature = from(signSchnorr(hash, privateKey));

  return !sighash ? signature : Buffer.concat([signature, from([sighash])]);
};

// Test scenarios
const tests = [
  {
    args: {vin: 0, witness: [keySpendSig({sighash: 0, vin: 0})]},
    msg: 'A default sighash key spend signs every amount',
    result: true,
  },
  {
    args: {vin: 0, witness: [keySpendSig({sighash: 0x81, vin: 0})]},
    msg: 'An ANYONECANPAY key spend does not sign every amount',
    result: false,
  },
  {
    args: {vin: 0, witness: [Buffer.alloc(64)]},
    msg: 'An invalid signature does not sign every amount',
    result: false,
  },
  {
    // SIGHASH_SINGLE for the second input has no output to hash
    args: {vin: 1, witness: [Buffer.concat([Buffer.alloc(64), from([3])])]},
    msg: 'A signature that cannot be hashed does not sign every amount',
    result: false,
  },
  {
    args: {vin: 0, witness: []},
    msg: 'An empty witness does not sign every amount',
    result: false,
  },
];

tests.forEach(({args, msg, result}) => {
  return test(msg, () => {
    const signs = signsEveryAmount({
      hashes,
      parts,
      spent: spent[args.vin],
      vin: args.vin,
      witness: args.witness,
    });

    equal(signs, result, msg);

    return;
  });
});
