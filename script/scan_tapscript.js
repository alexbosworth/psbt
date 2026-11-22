const {OP_PUSHDATA1} = require('bitcoin-ops');
const {OP_PUSHDATA2} = require('bitcoin-ops');
const {OP_PUSHDATA4} = require('bitcoin-ops');

const {opSuccessCodes} = require('./constants');
const {opSuccessRangeEnd} = require('./constants');
const {opSuccessRangeStart} = require('./constants');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const isInRange = n => n >= opSuccessRangeStart && n <= opSuccessRangeEnd;
const isOpSuccess = n => opSuccessCodes.includes(n) || isInRange(n);
const maxDirectPushByteLength = 75;
const pushLengthByteLengths = {
  [OP_PUSHDATA1]: 1,
  [OP_PUSHDATA2]: 2,
  [OP_PUSHDATA4]: 4,
};

/** Scan a tapscript for OP_SUCCESSx opcodes and pushes that do not decode

  As BIP 342 says, a tapscript with an OP_SUCCESSx opcode succeeds without
  running, when the script before the opcode decodes. A tapscript with a
  push that runs past its end before any OP_SUCCESSx fails without running.

  {
    script: <Tapscript Hex String>
  }

  @returns
  {
    is_decodable: <Script Decodes Up To Its End or OP_SUCCESSx Bool>
    is_success: <Script Succeeds With OP_SUCCESSx Bool>
  }
*/
module.exports = ({script}) => {
  const bytes = hexAsBuffer(script);

  for (let offset = 0; offset < bytes.length;) {
    const opcode = bytes[offset];

    // An OP_SUCCESSx opcode makes the script succeed
    if (isOpSuccess(opcode)) {
      return {is_decodable: true, is_success: true};
    }

    const lengthByteLength = pushLengthByteLengths[opcode] || 0;
    const start = offset + 1 + lengthByteLength;

    // Exit early when the length of a push runs past the end of the script
    if (start > bytes.length) {
      return {is_decodable: false, is_success: false};
    }

    const isDirect = opcode <= maxDirectPushByteLength;
    const isPushData = !!lengthByteLength;

    const readLength = () => bytes.readUIntLE(offset + 1, lengthByteLength);

    const pushLength = isPushData ? readLength() : 0;

    const end = start + (isDirect ? opcode : pushLength);

    // Exit early when a push runs past the end of the script
    if (end > bytes.length) {
      return {is_decodable: false, is_success: false};
    }

    offset = end;
  }

  return {is_decodable: true, is_success: false};
};
