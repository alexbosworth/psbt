const {createHash} = require('node:crypto');

const types = require('./../psbts/types');

/** Get the hash of a preimage that a PSBT preimage field is keyed by

  {
    preimage: <Preimage Buffer Object>
    type: <Preimage Type Hex String>
  }

  @returns
  {
    hash: <Hash Buffer Object>
  }
*/
module.exports = ({preimage, type}) => {
  // The preimage is hashed with each hash function of its type in turn
  const hash = types.preimages[type].reduce((data, algorithm) => {
    return createHash(algorithm).update(data).digest();
  },
  preimage);

  return {hash};
};
