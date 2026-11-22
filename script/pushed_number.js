const {OP_1} = require('bitcoin-ops');
const {OP_16} = require('bitcoin-ops');

const maxNumberByteLength = 4;
const maxSmallNumber = 16;
const signBit = 0x80;

/** Get the positive number that a script pushes the shortest way that it can

  A number up to 16 is pushed with its own opcode. A larger number is pushed
  as the fewest little endian bytes that leave the sign bit of the last byte
  clear. Numbers pushed as more than four bytes are not decoded.

  {
    script: <Number Push Script Buffer Object>
  }

  @returns
  {
    [number]: <Pushed Positive Number>
  }
*/
module.exports = ({script}) => {
  const [opcode] = script;
  const pushed = script.subarray(1);

  // A number from 1 to 16 is pushed with its own opcode
  if (script.length === 1 && opcode >= OP_1 && opcode <= OP_16) {
    return {number: opcode - OP_1 + 1};
  }

  const isPushed = !!pushed.length && opcode === pushed.length;

  // Exit early when the script is not a push of one to four bytes
  if (!isPushed || pushed.length > maxNumberByteLength) {
    return {};
  }

  const last = pushed.at(-1);
  const number = pushed.readUIntLE(0, pushed.length);

  // A last byte of zero is only there to clear the sign bit of the byte before
  const isPadded = !last && !(pushed.at(-2) & signBit);

  // Exit early when the number is negative, padded, or has its own opcode
  if (!!(last & signBit) || isPadded || number <= maxSmallNumber) {
    return {};
  }

  return {number};
};
