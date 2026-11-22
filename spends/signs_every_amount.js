const {isValidSchnorrSignature} = require('./../signatures');
const {sigHashAnyoneCanPay} = require('./../psbts/constants');
const signedTaprootSpend = require('./signed_taproot_spend');
const {taprootOutputKey} = require('./../utxos');
const {taprootSighashType} = require('./../signatures');
const {taprootSignatureHash} = require('./../sighash');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');

/** Determine if a final taproot witness has a valid signature of all amounts

  A taproot signature without SIGHASH_ANYONECANPAY commits to the amount of
  every input, so when it is valid with the amounts of a PSBT, the
  transaction can only be valid when those amounts are the amounts spent.

  Key spends and spends of leaf scripts that are the miniscript and_v of
  keys, k of n keys, timelocks and hashlocks are looked at. Spends with an
  annex are not.

  {
    hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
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
    vin: <Input Index Number>
    witness: [<Witness Stack Element Buffer Object>]
  }

  @returns
  <Has Valid Signature of Every Amount Bool>
*/
module.exports = ({hashes, parts, spent, vin, witness}) => {
  const {output_key} = taprootOutputKey({script: spent.script});

  // Exit early when the input is not taproot or the amounts are not known
  if (!output_key || !hashes.amounts || !witness.length) {
    return false;
  }

  // A signature that cannot be found or hashed does not sign every amount
  try {
    const signed = signedTaprootSpend({stack: witness});

    const keySpend = !signed.key_spend_sig ? [] : [{
      public_key: output_key,
      signature: signed.key_spend_sig,
    }];

    const signatures = [...keySpend, ...(signed.script_signatures || [])];

    return !!signatures.find(n => {
      const signature = hexAsBuffer(n.signature);

      const {hash_type} = taprootSighashType({signature});

      // A signature of only its own input does not commit to every amount
      if (!!(hash_type & sigHashAnyoneCanPay)) {
        return false;
      }

      const {hash} = taprootSignatureHash({
        hashes,
        parts,
        spent,
        vin,
        leaf_hash: n.leaf_hash,
        sighash: hash_type,
      });

      return isValidSchnorrSignature({
        hash,
        signature,
        public_key: hexAsBuffer(n.public_key),
      });
    });
  } catch (err) {
    return false;
  }
};
