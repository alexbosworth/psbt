const {equal} = require('node:assert').strict;
const test = require('node:test');

const crypto = require('node:crypto');
const {mock} = require('node:test');

// Signatures are made without randomness so that they are always the same
mock.method(crypto, 'randomBytes', size => Buffer.alloc(size));

const legacyTx = require('./../../transactions/legacy_transaction_components');
const {taprootCommitment} = require('./../../utxos');
const {taprootLeafCommitment} = require('./../../utxos');
const {taprootLeafHash} = require('./../../utxos');
const {taprootSharedHashes} = require('./../../sighash');
const {taprootSignature} = require('./../../spends');
const {taprootSignatureHash} = require('./../../sighash');
const taprootTweakedKey = require('./../../signatures/taproot_tweaked_key');
const {transactionParts} = require('./../../sighash');
const vectors = require('./../fixtures/bip341_wallet_vectors.json');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const leavesOf = tree => !tree ? [] : [tree].flat(Infinity);

// Run the tests
vectors.scriptPubKey.forEach(({expected, given, intermediary}, i) => {
  return test(`BIP 341 output script vector ${i} is committed`, () => {
    const leaves = leavesOf(given.scriptTree);

    const hashes = leaves.map(({leafVersion, script}) => {
      return taprootLeafHash({script, version: leafVersion}).hash;
    });

    equal(hashes.join(), (intermediary.leafHashes || []).join(), 'Leaves');

    const commitment = taprootCommitment({
      internal_key: given.internalPubkey,
      merkle_root: intermediary.merkleRoot || undefined,
    });

    equal(commitment.output_key, intermediary.tweakedPubkey, 'Output key');
    equal(`5120${commitment.output_key}`, expected.scriptPubKey, 'Script');

    // Each control block commits its leaf to the output key
    (expected.scriptPathControlBlocks || []).forEach((controlBlock, j) => {
      const leaf = taprootLeafCommitment({
        control_block: controlBlock,
        script: leaves[j].script,
      });

      equal(leaf.internal_key, given.internalPubkey, 'Internal key');
      equal(leaf.leaf_hash, hashes[j], 'Leaf hash');
      equal(leaf.merkle_root, intermediary.merkleRoot, 'Merkle root');
      equal(leaf.parity, commitment.parity, 'Parity');
      equal(leaf.version, leaves[j].leafVersion, 'Leaf version');

      return;
    });

    return;
  });
});

vectors.keyPathSpending.forEach(({given, inputSpending, intermediary}) => {
  const transaction = legacyTx({transaction: given.rawUnsignedTx});

  const parts = transactionParts({transaction});

  const spent = given.utxosSpent.map(utxo => {
    return {script: utxo.scriptPubKey, tokens: utxo.amountSats};
  });

  const hashes = taprootSharedHashes({parts, spent});

  test('BIP 341 key spend vector shared hashes are calculated', () => {
    const expected = intermediary;

    equal(bufferAsHex(hashes.amounts), expected.hashAmounts, 'Amounts');
    equal(bufferAsHex(hashes.outputs), expected.hashOutputs, 'Outputs');
    equal(bufferAsHex(hashes.prevouts), expected.hashPrevouts, 'Prevouts');
    equal(bufferAsHex(hashes.scripts), expected.hashScriptPubkeys, 'Scripts');
    equal(bufferAsHex(hashes.sequences), expected.hashSequences, 'Sequences');

    return;
  });

  return inputSpending.forEach(input => {
    const vin = input.given.txinIndex;

    return test(`BIP 341 key spend vector input ${vin} is signed`, () => {
      const tweaked = taprootTweakedKey({
        merkle_root: input.given.merkleRoot || undefined,
        private_key: hexAsBuffer(input.given.internalPrivkey),
      });

      const privateKey = bufferAsHex(tweaked.private_key);

      equal(privateKey, input.intermediary.tweakedPrivkey, 'Tweaked key');

      const {hash} = taprootSignatureHash({
        hashes,
        parts,
        vin,
        sighash: input.given.hashType,
        spent: spent[vin],
      });

      equal(bufferAsHex(hash), input.intermediary.sigHash, 'Signature hash');

      const {signature} = taprootSignature({
        hashes,
        parts,
        vin,
        private_key: tweaked.private_key,
        sighash_type: input.given.hashType || undefined,
        spent: spent[vin],
      });

      equal(signature, input.expected.witness[0], 'Got expected signature');

      return;
    });
  });
});
