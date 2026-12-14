const {pointAdd} = require('tiny-secp256k1');

const {from} = Buffer;

/** Add points together, where null is the point at infinity

  {
    points: [<Compressed Point Buffer Object or Null For Infinity>]
  }

  @returns
  {
    point: <Sum Compressed Point Buffer Object or Null For Infinity>
  }
*/
module.exports = ({points}) => {
  const point = points.reduce((sum, n) => {
    // Infinity is the identity point, so it adds nothing
    if (!sum || !n) {
      return sum || n;
    }

    const added = pointAdd(sum, n, true);

    // A point added to its negation is infinity, which is returned as null
    return !added ? null : from(added);
  },
  null);

  return {point};
};
