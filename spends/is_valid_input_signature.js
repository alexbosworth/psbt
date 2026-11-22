const inputSpend = require('./input_spend');
const {inputSignatureHash} = require('./../sighash');
const {isValidSchnorrSignature} = require('./../signatures');
const {isValidSignature} = require('./../signatures');
const {keyCodeByteLength} = require('./../psbts/constants');
const {taprootOutputKey} = require('./../utxos');
const {taprootSighashType} = require('./../signatures');
const {taprootSignatureHash} = require('./../sighash');
const types = require('./../psbts/types');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const typeOf = key => key.subarray(0, keyCodeByteLength).toString('hex');
const xOnlyKeyEnd = keyCodeByteLength + xOnlyKeyByteLength;

/** Determine if a signature of a PSBT input is valid for the key it is for

  A partial signature, a taproot key spend signature and a taproot script
  spend signature are checked against the transaction and the output that
  the input spends. A signature that cannot be checked is not valid.

  {
    hashes: {
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    input: {
      [redeem_script]: <Redeem Script Hex String>
      [witness_script]: <Witness Script Hex String>
    }
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    spent: {
      [script]: <Spent Output Script Hex String>
      [tokens]: <Spent Output Tokens Number>
    }
    taproot_hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    type: <Signature Key Buffer Object>
    value: <Signature Value Buffer Object>
    vin: <Input Index Number>
  }

  @returns
  <Signature Is Valid Bool>
*/
module.exports = args => {
  const {hashes, input, parts, spent, type, value, vin} = args;

  const data = type.subarray(keyCodeByteLength);
  const kind = typeOf(type);

  // A signature that cannot be hashed or decoded is not a valid signature
  try {
    // A partial signature signs how the input spends its output
    if (kind === types.input.partial_sig) {
      const spend = inputSpend({input, spent});

      const {hash} = inputSignatureHash({
        hashes,
        parts,
        vin,
        is_witness: spend.is_witness,
        script: spend.script,
        sighash: value.at(-1),
        tokens: spend.tokens,
      });

      return isValidSignature({hash, public_key: data, signature: value});
    }

    const isKeySpend = kind === types.input.tap_key_sig;
    const {output_key} = taprootOutputKey({script: spent.script});

    // Exit early when the signature is not a signature of a taproot output
    if (!output_key || (!isKeySpend && kind !== types.input.tap_script_sig)) {
      return false;
    }

    const leafHash = bufferAsHex(type.subarray(xOnlyKeyEnd));
    const leafKey = type.subarray(keyCodeByteLength, xOnlyKeyEnd);

    // A script spend signature also signs the hash of the leaf in its key
    const {hash} = taprootSignatureHash({
      parts,
      spent,
      vin,
      hashes: args.taproot_hashes,
      leaf_hash: isKeySpend ? undefined : leafHash,
      sighash: taprootSighashType({signature: value}).hash_type,
    });

    return isValidSchnorrSignature({
      hash,
      public_key: isKeySpend ? hexAsBuffer(output_key) : leafKey,
      signature: value,
    });
  } catch (err) {
    return false;
  }
};
