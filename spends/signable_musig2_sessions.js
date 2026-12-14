const isSignedMusig2Session = require('./is_signed_musig2_session');

/** Find the MuSig2 sessions of an input that signing keys can sign now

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
      }]
      [taproot_key_spend_sig]: <Taproot Key Spend Signature Hex String>
      [taproot_script_signatures]: [{
        leaf_hash: <Taproot Leaf Hash Hex String>
        public_key: <Signing X Only Public Key Hex String>
      }]
    }
    keys: <Signing Keys By Compressed Public Key Hex Map Object>
    sessions: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      [leaf_hash]: <Spent Leaf Hash Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
      public_key: <Signing X Only Public Key Hex String>
    }]
  }

  @returns
  {
    sessions: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      fresh: [<Signing Participant Compressed Public Key Hex String>]
      [leaf_hash]: <Spent Leaf Hash Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
    }]
  }
*/
module.exports = ({input, keys, sessions}) => {
  const signable = sessions.map(session => {
    // A session with its aggregate signature already needs no more rounds
    if (isSignedMusig2Session({input, session})) {
      return undefined;
    }

    // A field is for the session when it has the session's keys
    const isForSession = n => n.aggregate_key === session.aggregate_key &&
      n.leaf_hash === session.leaf_hash;

    const nonced = (input.musig2_public_nonces || [])
      .filter(isForSession)
      .map(n => n.participant_key);

    const signed = (input.musig2_partial_signatures || [])
      .filter(isForSession)
      .map(n => n.participant_key);

    const participants = session.participant_keys;

    // Signing keys without a nonce can sign without keeping a secret nonce
    const fresh = participants.filter(n => {
      return keys.has(n) && !nonced.includes(n) && !signed.includes(n);
    });

    const others = participants.filter(n => !fresh.includes(n));

    // Since secret nonces are not kept, every other participant needs a nonce
    if (!fresh.length || !others.every(n => nonced.includes(n))) {
      return undefined;
    }

    return {...session, fresh};
  });

  return {sessions: signable.filter(n => !!n)};
};
