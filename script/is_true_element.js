const negativeZero = 0x80;

/** Determine if a stack element is true, the way that a script reads it

  An element is false when every byte is zero, or when every byte is zero
  but the last, which is the sign bit of a negative zero.

  {
    element: <Stack Element Buffer Object>
  }

  @returns
  <Element Is True Bool>
*/
module.exports = ({element}) => {
  const last = element.length - 1;

  return !!element.find((byte, i) => {
    // A sign bit alone at the end is a negative zero, which is false
    if (i === last && byte === negativeZero) {
      return false;
    }

    return byte !== 0;
  });
};
