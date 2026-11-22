const {OP_0} = require('bitcoin-ops');
const {OP_1} = require('bitcoin-ops');
const {OP_16} = require('bitcoin-ops');
const {OP_1NEGATE} = require('bitcoin-ops');

const emptyElement = Buffer.alloc(0);
const {from} = Buffer;
const {isBuffer} = Buffer;
const negativeOne = from([0x81]);

/** Get the data that a decoded script element pushes onto the stack

  A data push pushes its data. OP_0 pushes an empty element, OP_1NEGATE
  pushes -1, and OP_1 to OP_16 push the numbers 1 to 16. Other opcodes,
  including OP_RESERVED, do not push data.

  {
    element: <Pushed Data Buffer Object or Opcode Number>
  }

  @returns
  {
    [data]: <Pushed Data Buffer Object>
  }
*/
module.exports = ({element}) => {
  // Data pushes push their data
  if (isBuffer(element)) {
    return {data: element};
  }

  // OP_0 pushes an empty element
  if (element === OP_0) {
    return {data: emptyElement};
  }

  // OP_1NEGATE pushes the number -1
  if (element === OP_1NEGATE) {
    return {data: negativeOne};
  }

  // Exit early when the opcode is not one that pushes a number
  if (element < OP_1 || element > OP_16) {
    return {};
  }

  // OP_1 to OP_16 push the numbers 1 to 16
  return {data: from([element - OP_1 + 1])};
};
