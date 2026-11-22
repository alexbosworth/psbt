const {OP_PUSHDATA1} = require('bitcoin-ops');
const {OP_PUSHDATA4} = require('bitcoin-ops');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const maxDirectPushByteLength = 75;

/** Split a script into its opcodes and the data that they push

  Data is only pushed with a direct push. A script with OP_PUSHDATA pushes,
  or with a push that runs past the end of the script, has no tokens.

  {
    script: <Script Hex String>
  }

  @returns
  {
    [tokens]: [{
      [data]: <Pushed Data Buffer Object>
      opcode: <Opcode Number>
      raw: <Opcode and Pushed Data Buffer Object>
    }]
  }
*/
module.exports = ({script}) => {
  const bytes = hexAsBuffer(script);
  const tokens = [];

  for (let offset = 0; offset < bytes.length;) {
    const opcode = bytes[offset];

    // Exit early when data is pushed with an OP_PUSHDATA opcode
    if (opcode >= OP_PUSHDATA1 && opcode <= OP_PUSHDATA4) {
      return {};
    }

    const size = opcode <= maxDirectPushByteLength ? opcode : 0;

    const end = offset + 1 + size;

    // Exit early when a push runs past the end of the script
    if (end > bytes.length) {
      return {};
    }

    tokens.push({
      opcode,
      data: !!size ? bytes.subarray(offset + 1, end) : undefined,
      raw: bytes.subarray(offset, end),
    });

    offset = end;
  }

  return {tokens};
};
