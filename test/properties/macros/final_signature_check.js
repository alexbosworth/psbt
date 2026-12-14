const {decodePsbt} = require('./../../../');
const ref = require('./../../bips/macros/reference');

const leafVersionMask = 0xfe;

// Read a compact size number at an offset of a buffer
const readSize = (data, offset) => {
  const first = data[offset];

  if (first < 0xfd) {
    return {size: first, start: offset + 1};
  }

  return {size: data.readUInt16LE(offset + 1), start: offset + 3};
};

// The x-only keys that a leaf script pushes, in order
const leafKeys = script => {
  const keys = [];

  for (let i = 0; i < script.length;) {
    const op = script.slice(i, i + 2);

    // A push of 32 bytes is an x-only key
    if (op === '20') {
      keys.push(script.slice(i + 2, i + 66));

      i += 66;

      continue;
    }

    i += 2;
  }

  return keys;
};

// Parse length prefixed witness elements, as decoded without their count
const witnessStack = hex => {
  const data = Buffer.from(hex, 'hex');
  const elements = [];

  let offset = 0;

  while (offset < data.length) {
    const element = readSize(data, offset);

    elements.push(data.subarray(element.start, element.start + element.size));

    offset = element.start + element.size;
  }

  return elements.map(n => n.toString('hex'));
};

/** Check the signatures of a finalized taproot input with BIP 340 against
  the BIP 341 message that the reference implementation computes

  A leaf spend has a signature for each key that its leaf checks, or an empty
  element for a key that doesn't sign.

  {
    output_key: <Taproot Output Key Hex String>
    prevouts: [{
      script: <Output Script Hex String>
      value: <Output Value Number>
    }]
    psbt: <PSBT Hex String>
    vin: <Input Index Number>
  }

  @returns
  <Signature Is Valid Bool>
*/
module.exports = ({output_key, prevouts, psbt, vin}) => {
  const input = decodePsbt({psbt}).inputs[vin];
  const stack = witnessStack(input.final_scriptwitness);
  const transaction = decodePsbt({psbt}).unsigned_transaction;

  // A key spend has its signature alone, a leaf spend ends with the leaf
  const isKeySpend = stack.length === 1;

  const [controlBlock, script] = stack.slice().reverse();

  const leafVersion = isKeySpend ? undefined :
    Buffer.from(controlBlock, 'hex')[0] & leafVersionMask;

  // A leaf checks the x-only keys that it pushes, and a key spend the output
  const keys = isKeySpend ? [output_key] : leafKeys(script);

  // Signatures are on the stack in the reverse order of the keys they sign
  const signatures = stack.slice(0, keys.length).reverse();

  // A missing signature of a key is an empty element
  return keys.every((publicKey, i) => {
    const signature = signatures[i];

    if (!signature) {
      return true;
    }

    const isDefault = signature.length === 128;
    const hashType = isDefault ? 0 : parseInt(signature.slice(128), 16);

    // BIP 341: a 65 byte signature with a sighash type of zero is invalid
    if (!isDefault && !hashType) {
      return false;
    }

    const message = ref.sigHash({
      prevouts,
      transaction,
      vin,
      hash_type: hashType,
      leaf_hash: isKeySpend ? undefined : ref.tapLeafHash(script, leafVersion),
    });

    return ref.verifySchnorr({
      message,
      public_key: publicKey,
      signature: signature.slice(0, 128),
    });
  });
};
