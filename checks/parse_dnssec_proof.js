const bufferAsHex = buffer => buffer.toString('hex');
const domainSeparator = '@';
const fixedRecordByteLength = 10;
const isPrintableAscii = n => n >= 0x21 && n <= 0x7e;
const labelLengthByteLength = 1;
const maxLabelByteLength = 63;
const maxNameByteLength = 255;
const nameLengthByteLength = 1;
const pointerFlags = 0xc0;
const recordDataLengthOffset = 8;

/** Parse the BIP 353 DNSSEC proof of the human-readable name of an output

  {
    value: <PSBT_OUT_DNSSEC_PROOF Value Buffer Object>
  }

  @throws
  <Error>

  @returns
  {
    name: <BIP 353 Human-Readable Name String>
    proof: <RFC 9102 DNSSEC Authentication Chain Hex String>
  }
*/
module.exports = ({value}) => {
  // The value starts with the byte length of the human-readable name
  if (!value.length || !value[0]) {
    throw new Error('ExpectedHumanReadableNameForDnssecProof');
  }

  const nameEnd = nameLengthByteLength + value[0];

  // The name must be as long as its length says
  if (nameEnd > value.length) {
    throw new Error('ExpectedFullHumanReadableNameForDnssecProof');
  }

  const nameBytes = value.subarray(nameLengthByteLength, nameEnd);

  // Names are printable ASCII without spaces, as non-ASCII names are
  // encoded as punycode
  if (!nameBytes.every(isPrintableAscii)) {
    throw new Error('InvalidHumanReadableNameForDnssecProof');
  }

  const name = nameBytes.toString('ascii');
  const parts = name.split(domainSeparator);

  // A name is a user and a domain, without the bitcoin sign prefix
  if (parts.length !== 2 || parts.some(part => !part)) {
    throw new Error('InvalidHumanReadableNameForDnssecProof');
  }

  const proof = value.subarray(nameEnd);

  // An authentication chain has at least one resource record
  if (!proof.length) {
    throw new Error('ExpectedResourceRecordsForDnssecProof');
  }

  let cursor = 0;

  // Records are walked one at a time to check that each one is complete
  while (cursor < proof.length) {
    let isNameEnded = false;
    let ownerLength = 0;

    // The owner name is a series of labels that ends with an empty label
    while (!isNameEnded) {
      // The owner name must end before the proof does
      if (cursor >= proof.length) {
        throw new Error('ExpectedFullResourceRecordInDnssecProof');
      }

      const labelLength = proof[cursor];

      // Names in an authentication chain are never compressed
      if ((labelLength & pointerFlags) === pointerFlags) {
        throw new Error('UnexpectedCompressedNameInDnssecProof');
      }

      // A label is at most 63 bytes
      if (labelLength > maxLabelByteLength) {
        throw new Error('InvalidNameLabelInDnssecProof');
      }

      isNameEnded = !labelLength;

      ownerLength += labelLengthByteLength + labelLength;

      cursor += labelLengthByteLength + labelLength;
    }

    // A name is at most 255 bytes, counting the length of each label
    if (ownerLength > maxNameByteLength) {
      throw new Error('UnexpectedNameLengthInDnssecProof');
    }

    // The type, class, TTL and data length follow the owner name
    if (cursor + fixedRecordByteLength > proof.length) {
      throw new Error('ExpectedFullResourceRecordInDnssecProof');
    }

    const dataOffset = cursor + recordDataLengthOffset;

    cursor += fixedRecordByteLength + proof.readUInt16BE(dataOffset);

    // The record data must end within the proof
    if (cursor > proof.length) {
      throw new Error('ExpectedFullResourceRecordInDnssecProof');
    }
  }

  return {name, proof: bufferAsHex(proof)};
};
