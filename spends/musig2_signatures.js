const {verifySchnorr} = require('tiny-secp256k1');

const {aggregateNonces} = require('./../musig2');
const {aggregatePartialSignatures} = require('./../musig2');
const {defaultTapSigHashType} = require('./../signatures/constants');
const {isValidPartialSignature} = require('./../musig2');

const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');

// Check the partial signatures of a session and aggregate them
const aggregatedSignature = ({participants, publicKeys, session}) => {
  const nonces = participants.map(n => hexAsBuffer(n.nonce.public_nonce));

  let aggregateNonce;

  // An invalid nonce is blamed on the participant that gave it
  try {
    aggregateNonce = aggregateNonces({public_nonces: nonces}).aggregate_nonce;
  } catch (err) {
    const participant = session.participant_keys[err.cause.signer];

    throw new Error(err.message, {cause: {participant_key: participant}});
  }

  const partialSignatures = participants.map((participant, i) => {
    const signature = hexAsBuffer(participant.signature.partial_signature);

    // Each partial signature has to be valid for its participant
    const {is_valid} = isValidPartialSignature({
      aggregate_nonce: aggregateNonce,
      message: session.message,
      partial_signature: signature,
      public_key: publicKeys[i],
      public_keys: publicKeys,
      public_nonce: hexAsBuffer(participant.nonce.public_nonce),
      tweaks: session.tweaks,
    });

    // An invalid partial signature is blamed on the participant that signed
    if (!is_valid) {
      throw new Error('ExpectedValidMusig2PartialSignature', {
        cause: {participant_key: session.participant_keys[i]},
      });
    }

    return signature;
  });

  const {signature} = aggregatePartialSignatures({
    aggregate_nonce: aggregateNonce,
    message: session.message,
    partial_signatures: partialSignatures,
    public_keys: publicKeys,
    tweaks: session.tweaks,
  });

  const key = hexAsBuffer(session.public_key);

  // The signature has to be valid for the key that it signs for
  if (!verifySchnorr(session.message, key, signature)) {
    throw new Error('UnexpectedInvalidMusig2Signature');
  }

  return signature;
};

/** Aggregate the signed MuSig2 sessions of an input into signatures

  {
    input: {
      [musig2_partial_signatures]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        partial_signature: <Partial Signature Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
      }]
      [musig2_public_nonces]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
        public_nonce: <Public Nonce Hex String>
      }]
      [sighash_type]: <Input Sighash Type Number>
      [taproot_key_spend_sig]: <Taproot Key Spend Signature Hex String>
      [taproot_script_signatures]: [{
        leaf_hash: <Taproot Leaf Hash Hex String>
        public_key: <Leaf Script X Only Public Key Hex String>
      }]
    }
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
    [err]: <Error of a Session That Could Not Be Aggregated Object>
    [key_spend_sig]: <Taproot Key Spend Signature Hex String>
    script_signatures: [{
      leaf_hash: <Taproot Leaf Hash Hex String>
      public_key: <Leaf Script X Only Public Key Hex String>
      signature: <Taproot Script Spend Signature Hex String>
    }]
  }
*/
module.exports = ({input, sessions}) => {
  const hasSigHash = input.sighash_type !== undefined;
  const scriptSignatures = [];
  let err;
  let keySpendSig;

  const sighash = hasSigHash ? input.sighash_type : defaultTapSigHashType;

  // A signature of a sighash type that is not the default ends with it
  const flag = sighash === defaultTapSigHashType ? [] : [from([sighash])];

  // A signature is made once for each key spend or leaf, while signatures
  // that the input already has are made again to replace any invalid one
  const signedLeaves = new Set();

  sessions.forEach(session => {
    const isKeySpend = session.leaf_hash === undefined;
    const leafId = `${session.public_key}:${session.leaf_hash}`;

    // Exit early when the session's signature is already made here
    if (isKeySpend ? keySpendSig !== undefined : signedLeaves.has(leafId)) {
      return;
    }

    // A field is for the session when it has the session's keys
    const isForSession = n => n.aggregate_key === session.aggregate_key &&
      n.leaf_hash === session.leaf_hash;

    const nonces = (input.musig2_public_nonces || []).filter(isForSession);
    const signatures = (input.musig2_partial_signatures || [])
      .filter(isForSession);

    const participants = session.participant_keys.map(key => ({
      nonce: nonces.find(n => n.participant_key === key),
      signature: signatures.find(n => n.participant_key === key),
    }));

    // Exit early when a participant has not given a nonce and a signature
    if (participants.find(n => !n.nonce || !n.signature)) {
      return;
    }

    const publicKeys = session.participant_keys.map(hexAsBuffer);

    let signature;

    // A session that cannot be aggregated is skipped, keeping its error
    try {
      signature = aggregatedSignature({participants, publicKeys, session});
    } catch (error) {
      err = err || error;

      return;
    }

    const encoded = bufferAsHex(concat([signature, ...flag]));

    if (isKeySpend) {
      keySpendSig = encoded;

      return;
    }

    signedLeaves.add(leafId);

    return scriptSignatures.push({
      leaf_hash: session.leaf_hash,
      public_key: session.public_key,
      signature: encoded,
    });
  });

  return {
    err,
    key_spend_sig: keySpendSig,
    script_signatures: scriptSignatures,
  };
};
