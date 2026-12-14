const {randomBytes} = require('node:crypto');

const {aggregateNonces} = require('./../musig2');
const {deterministicSign} = require('./../musig2');
const {generateNonce} = require('./../musig2');
const {partialSign} = require('./../musig2');
const signableMusig2Sessions = require('./signable_musig2_sessions');

const bufferAsHex = buffer => buffer.toString('hex');
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');

// Aggregate the nonces of participant keys, blaming the key of a bad nonce
const aggregateNoncesOf = ({keys, nonces}) => {
  try {
    return aggregateNonces({
      public_nonces: keys.map(n => nonces.get(n)),
    }).aggregate_nonce;
  } catch (err) {
    // An error without a signer to blame is not about one nonce
    if (!err.cause) {
      throw err;
    }

    throw new Error(err.message, {
      cause: {participant_key: keys[err.cause.signer]},
    });
  }
};
const randomByteLength = 32;

/** Make the MuSig2 nonces and partial signatures of signing keys for an input

  {
    input: {
      [musig2_partial_signatures]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
      }]
      [musig2_public_nonces]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
        public_nonce: <Public Nonce Hex String>
      }]
    }
    keys: <Signing Keys By Compressed Public Key Hex Map Object>
    sessions: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      [leaf_hash]: <Spent Leaf Hash Hex String>
      message: <Signature Hash Buffer Object>
      participant_keys: [<Participant Compressed Public Key Hex String>]
      public_key: <X Only Key That the Signature Signs For Hex String>
      tweaks: [{
        is_xonly: <Tweak Is X Only Bool>
        tweak: <Tweak Buffer Object>
      }]
    }]
  }

  @returns
  {
    partial_signatures: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      [leaf_hash]: <Taproot Leaf Hash Hex String>
      partial_signature: <Partial Signature Hex String>
      participant_key: <Participant Compressed Public Key Hex String>
    }]
    public_nonces: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      [leaf_hash]: <Taproot Leaf Hash Hex String>
      participant_key: <Participant Compressed Public Key Hex String>
      public_nonce: <Public Nonce Hex String>
    }]
  }
*/
module.exports = ({input, keys, sessions}) => {
  const partialSignatures = [];
  const publicNonces = [];

  const signable = signableMusig2Sessions({input, keys, sessions});

  signable.sessions.forEach(session => {
    const nonces = new Map();

    // A field is for the session when it has the session's keys
    const isForSession = n => n.aggregate_key === session.aggregate_key &&
      n.leaf_hash === session.leaf_hash;

    (input.musig2_public_nonces || []).filter(isForSession).forEach(n => {
      return nonces.set(n.participant_key, hexAsBuffer(n.public_nonce));
    });

    const {fresh} = session;
    const participants = session.participant_keys;
    const others = participants.filter(n => !fresh.includes(n));
    const publicKeys = participants.map(hexAsBuffer);

    // A field added for the session has the session's keys
    const fieldOf = participant => {
      const field = {
        aggregate_key: session.aggregate_key,
        participant_key: participant,
      };

      // A key spend has no leaf hash
      if (session.leaf_hash === undefined) {
        return field;
      }

      return {...field, leaf_hash: session.leaf_hash};
    };

    // With other nonces known, the last signing key uses a derived nonce
    const [last] = !others.length ? [] : fresh.slice(-1);

    // The other signing keys make nonces that sign in this call only
    const secrets = new Map(fresh.filter(n => n !== last).map(n => {
      const generated = generateNonce({
        aggregate_key: hexAsBuffer(session.public_key),
        message: session.message,
        private_key: keys.get(n).private_key,
        public_key: hexAsBuffer(n),
        random: randomBytes(randomByteLength),
      });

      nonces.set(n, generated.public_nonce);

      return [n, generated.secret_nonce];
    }));

    if (!!last) {
      const aggregate_nonce = aggregateNoncesOf({
        nonces,
        keys: participants.filter(n => n !== last),
      });

      const {partial_signature, public_nonce} = deterministicSign({
        aggregate_other_nonce: aggregate_nonce,
        message: session.message,
        private_key: keys.get(last).private_key,
        public_keys: publicKeys,
        random: randomBytes(randomByteLength),
        tweaks: session.tweaks,
      });

      nonces.set(last, public_nonce);

      partialSignatures.push({
        ...fieldOf(last),
        partial_signature: bufferAsHex(partial_signature),
      });
    }

    const aggregate_nonce = aggregateNoncesOf({nonces, keys: participants});

    // Each secret nonce signs once, right away, and is not kept
    secrets.forEach((secret, n) => {
      const {partial_signature} = partialSign({
        aggregate_nonce,
        message: session.message,
        private_key: keys.get(n).private_key,
        public_keys: publicKeys,
        secret_nonce: secret,
        tweaks: session.tweaks,
      });

      return partialSignatures.push({
        ...fieldOf(n),
        partial_signature: bufferAsHex(partial_signature),
      });
    });

    // The nonces of the signing keys are added in the participants' order
    fresh.forEach(n => {
      return publicNonces.push({
        ...fieldOf(n),
        public_nonce: bufferAsHex(nonces.get(n)),
      });
    });

    return;
  });

  return {
    partial_signatures: partialSignatures,
    public_nonces: publicNonces,
  };
};
