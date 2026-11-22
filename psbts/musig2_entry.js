const {compressedKeyByteLength} = require('./constants');

const bufferAsHex = buffer => buffer.toString('hex');
const participantsType = 'participant_pubkeys';
const pubNonceType = 'pub_nonce';

/** Get the decoded entry of a checked BIP 373 MuSig2 field

  Participant public keys are keyed by their aggregate public key. Public
  nonces and partial signatures are keyed by a participant public key, the
  aggregate public key and an optional taproot leaf hash.

  {
    data: <Key Data Buffer Object>
    type: <MuSig2 Field Type String>
    value: <Value Buffer Object>
  }

  @returns
  {
    entry: {
      aggregate_key: <Aggregate Public Key Hex String>
      [leaf_hash]: <Taproot Leaf Hash Hex String>
      [partial_signature]: <Partial Signature Hex String>
      [participant_key]: <Participant Public Key Hex String>
      [participant_keys]: [<Participant Public Key Hex String>]
      [public_nonce]: <Public Nonce Hex String>
    }
    field: <Decoded PSBT Field Name String>
  }
*/
module.exports = ({data, type, value}) => {
  // Participant public keys follow one after another in the value
  if (type === participantsType) {
    const count = value.length / compressedKeyByteLength;

    const participantKeys = Array.from({length: count}, (_, i) => {
      const start = i * compressedKeyByteLength;

      const end = start + compressedKeyByteLength;

      return bufferAsHex(value.subarray(start, end));
    });

    return {
      entry: {
        aggregate_key: bufferAsHex(data),
        participant_keys: participantKeys,
      },
      field: 'musig2_participants',
    };
  }

  const aggregateEnd = compressedKeyByteLength * 2;

  const aggregateKey = data.subarray(compressedKeyByteLength, aggregateEnd);
  const leafHash = data.subarray(aggregateEnd);
  const participantKey = data.subarray(0, compressedKeyByteLength);

  const keys = {
    aggregate_key: bufferAsHex(aggregateKey),
    leaf_hash: bufferAsHex(leafHash) || undefined,
    participant_key: bufferAsHex(participantKey),
  };

  // A public nonce is the nonce that a participant commits to
  if (type === pubNonceType) {
    return {
      entry: {...keys, public_nonce: bufferAsHex(value)},
      field: 'musig2_public_nonces',
    };
  }

  return {
    entry: {...keys, partial_signature: bufferAsHex(value)},
    field: 'musig2_partial_signatures',
  };
};
