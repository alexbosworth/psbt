const {isPointCompressed} = require('tiny-secp256k1');

const {compressedKeyByteLength} = require('./../psbts/constants');

const nonceByteLength = 66;
const partialSigByteLength = 32;
const partialSigType = 'partial_sig';
const participantDataByteLengths = [66, 98];
const participantsType = 'participant_pubkeys';
const pubNonceType = 'pub_nonce';

/** Check a BIP 373 MuSig2 field the way that Bitcoin Core does when decoding

  Participant public keys are keyed by their aggregate public key. Public
  nonces and partial signatures are keyed by a participant public key, the
  aggregate public key and an optional taproot leaf hash.

  {
    data: <Key Data Buffer Object>
    type: <MuSig2 Field Type String>
    value: <Value Buffer Object>
  }

  @throws
  <ExpectedValidMusig2AggregatePublicKey Error>
  <ExpectedValidMusig2ParticipantPublicKey Error>
  <ExpectedValidKeySizeForMusig2Field Error>
  <ExpectedValidSizeForMusig2PartialSignature Error>
  <ExpectedValidSizeForMusig2ParticipantPublicKeys Error>
  <ExpectedValidSizeForMusig2PublicNonce Error>
*/
module.exports = ({data, type, value}) => {
  // Participant public keys are keyed by only their aggregate public key
  if (type === participantsType) {
    if (data.length !== compressedKeyByteLength) {
      throw new Error('ExpectedValidKeySizeForMusig2Field');
    }

    if (!isPointCompressed(data)) {
      throw new Error('ExpectedValidMusig2AggregatePublicKey');
    }

    // The value is the participant public keys, one after another
    if (value.length % compressedKeyByteLength) {
      throw new Error('ExpectedValidSizeForMusig2ParticipantPublicKeys');
    }

    const size = compressedKeyByteLength;

    for (let start = 0; start < value.length; start += size) {
      if (!isPointCompressed(value.subarray(start, start + size))) {
        throw new Error('ExpectedValidMusig2ParticipantPublicKey');
      }
    }

    return;
  }

  // Nonces and signatures are keyed by a participant and the aggregate key
  if (!participantDataByteLengths.includes(data.length)) {
    throw new Error('ExpectedValidKeySizeForMusig2Field');
  }

  const aggregateEnd = compressedKeyByteLength * 2;

  const aggregate = data.subarray(compressedKeyByteLength, aggregateEnd);

  if (!isPointCompressed(aggregate)) {
    throw new Error('ExpectedValidMusig2AggregatePublicKey');
  }

  if (!isPointCompressed(data.subarray(0, compressedKeyByteLength))) {
    throw new Error('ExpectedValidMusig2ParticipantPublicKey');
  }

  // A public nonce is two compressed points
  if (type === pubNonceType && value.length !== nonceByteLength) {
    throw new Error('ExpectedValidSizeForMusig2PublicNonce');
  }

  // A partial signature is a 32 byte number
  if (type === partialSigType && value.length !== partialSigByteLength) {
    throw new Error('ExpectedValidSizeForMusig2PartialSignature');
  }

  return;
};
