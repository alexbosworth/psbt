const {inputSignatureHash} = require('./../sighash');
const {isValidSignature} = require('./../signatures');
const {scriptTemplate} = require('./../script');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');

/** Match the signatures of a multisig spend to the keys that made them

  Signatures are checked against the keys in order, the way that
  OP_CHECKMULTISIG checks them: each signature is for the first key after
  the key of the signature before it that the signature is valid for.

  {
    hashes: {
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    [is_witness]: <Input Is Signed as a Version 0 Witness Input Bool>
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    script: <Multisig Script Hex String>
    signatures: [<Signature Hex String>]
    [tokens]: <Spent Output Tokens Number>
    vin: <Input Index Number>
  }

  @throws
  <ExpectedValidMultisigSignaturesToConvertTransaction Error>

  @returns
  {
    signatures: [{
      hash_type: <Signature Hash Type Number>
      public_key: <Public Key Hex String>
      signature: <Signature Hex String>
    }]
  }
*/
module.exports = args => {
  const hashes = new Map();
  const {keys} = scriptTemplate({script: args.script});

  const {matched} = args.signatures.reduce((found, hex) => {
    const signature = hexAsBuffer(hex);

    const sighash = signature.at(-1);

    // A hash to sign is calculated once for each sighash type
    if (!hashes.has(sighash)) {
      const {hash} = inputSignatureHash({
        sighash,
        hashes: args.hashes,
        is_witness: args.is_witness,
        parts: args.parts,
        script: args.script,
        tokens: args.tokens,
        vin: args.vin,
      });

      hashes.set(sighash, hash);
    }

    // The signature is for the next key that it is a valid signature of
    const index = keys.findIndex((key, i) => {
      if (i < found.next) {
        return false;
      }

      // A signature that cannot be decoded is not a signature of the key
      try {
        return isValidSignature({
          signature,
          hash: hashes.get(sighash),
          public_key: key,
        });
      } catch (err) {
        return false;
      }
    });

    // Exit early when the signature is not for a key after the last one
    if (index === -1) {
      throw new Error('ExpectedValidMultisigSignaturesToConvertTransaction');
    }

    const match = {
      hash_type: sighash,
      public_key: bufferAsHex(keys[index]),
      signature: hex,
    };

    return {matched: [...found.matched, match], next: index + 1};
  },
  {matched: [], next: 0});

  return {signatures: matched};
};
