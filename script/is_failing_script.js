const {scriptAsScriptElements} = require('@alexbosworth/blockchain');
const {OP_16} = require('bitcoin-ops');
const {OP_ELSE} = require('bitcoin-ops');
const {OP_ENDIF} = require('bitcoin-ops');
const {OP_IF} = require('bitcoin-ops');
const {OP_NOTIF} = require('bitcoin-ops');
const {OP_VERIF} = require('bitcoin-ops');
const {OP_VERNOTIF} = require('bitcoin-ops');

const {disabledOpcodes} = require('./constants');
const {maxOpcodesCount} = require('./constants');
const {maxScriptByteLength} = require('./constants');
const {maxStackElementByteLength} = require('./constants');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const {isBuffer} = Buffer;
const isOpcode = n => !isBuffer(n) && n > OP_16;
const isOversized = n => isBuffer(n) && n.length > maxStackElementByteLength;
const isVerIf = n => n === OP_VERIF || n === OP_VERNOTIF;
const unbalanced = -1;

/** Determine if a script fails whatever stack it runs on

  A script fails when it does not decode, pushes more than 520 bytes, has
  OP_VERIF or OP_VERNOTIF, or has an OP_ELSE or OP_ENDIF without an OP_IF or
  an OP_IF without an OP_ENDIF, even where it does not run.

  A legacy or version 0 witness script also fails when it is over 10,000
  bytes, has more than 201 opcodes that are not pushes, or has a disabled
  opcode. A tapscript has no such limits, and its disabled opcodes are
  OP_SUCCESSx opcodes, so a tapscript is checked for OP_SUCCESSx first.

  {
    [is_tapscript]: <Script Is a Tapscript Bool>
    script: <Script Hex String>
  }

  @returns
  <Script Always Fails Bool>
*/
module.exports = ({is_tapscript, script}) => {
  const isLegacy = !is_tapscript;

  // A legacy script over 10,000 bytes fails
  if (isLegacy && hexAsBuffer(script).length > maxScriptByteLength) {
    return true;
  }

  const {elements} = scriptAsScriptElements({script});

  // A script that does not decode fails
  if (!elements) {
    return true;
  }

  // A push of more than 520 bytes fails
  if (!!elements.find(isOversized)) {
    return true;
  }

  // OP_VERIF and OP_VERNOTIF fail even in a branch that does not run
  if (!!elements.find(isVerIf)) {
    return true;
  }

  // Conditionals are opened and closed even in branches that do not run
  const depth = elements.reduce((open, n) => {
    // An OP_ELSE or OP_ENDIF without an OP_IF leaves the script unbalanced
    if (open === unbalanced) {
      return open;
    }

    if (n === OP_IF || n === OP_NOTIF) {
      return open + 1;
    }

    if (n === OP_ELSE) {
      return !open ? unbalanced : open;
    }

    if (n === OP_ENDIF) {
      return !open ? unbalanced : open - 1;
    }

    return open;
  },
  0);

  // Every OP_IF needs its OP_ENDIF
  if (!!depth) {
    return true;
  }

  // Exit early when the script is a tapscript, which has no more limits
  if (!isLegacy) {
    return false;
  }

  // More than 201 opcodes that are not pushes fail in a legacy script
  if (elements.filter(isOpcode).length > maxOpcodesCount) {
    return true;
  }

  // Disabled opcodes fail even in a branch that does not run
  return !!elements.find(n => disabledOpcodes.includes(n));
};
