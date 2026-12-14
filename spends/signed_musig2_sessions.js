/** Find the MuSig2 sessions of an input that every participant has signed

  {
    input: {
      [musig2_partial_signatures]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        [leaf_hash]: <Taproot Leaf Hash Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
      }]
    }
    sessions: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      [leaf_hash]: <Spent Leaf Hash Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
    }]
  }

  @returns
  {
    sessions: [{
      aggregate_key: <Aggregate Compressed Public Key Hex String>
      [leaf_hash]: <Spent Leaf Hash Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
    }]
  }
*/
module.exports = ({input, sessions}) => {
  const signatures = input.musig2_partial_signatures || [];

  // Every participant of a signed session has a partial signature for it
  const signed = sessions.filter(session => {
    return session.participant_keys.every(key => {
      return !!signatures.find(n => {
        return n.aggregate_key === session.aggregate_key &&
          n.leaf_hash === session.leaf_hash &&
          n.participant_key === key;
      });
    });
  });

  return {sessions: signed};
};
