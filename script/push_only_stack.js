const {scriptAsScriptElements} = require('@alexbosworth/blockchain');
const {OP_16} = require('bitcoin-ops');

const {maxStackElementByteLength} = require('./constants');
const {maxStackElementsCount} = require('./constants');
const pushedData = require('./pushed_data');

const isPushOpcode = n => typeof n !== 'number' || n <= OP_16;

/** Run a script that only pushes data on top of a stack

  A script that does not decode fails, as do pushes of OP_RESERVED, pushes
  of more than 520 bytes, and a stack of more than 1,000 elements. A script
  with opcodes that do not push data is not run.

  {
    script: <Script Hex String>
    stack: [<Stack Element Buffer Object>]
  }

  @returns
  {
    [is_failed]: <Script Fails Bool>
    [stack]: [<Stack Element After the Script Runs Buffer Object>]
  }
*/
module.exports = ({script, stack}) => {
  const {elements} = scriptAsScriptElements({script});

  // A script that does not decode fails when it runs
  if (!elements) {
    return {is_failed: true};
  }

  // Exit early when the script has opcodes that do more than push data
  if (!!elements.find(n => !isPushOpcode(n))) {
    return {};
  }

  const pushed = elements.map(element => pushedData({element}).data);

  // OP_RESERVED is not a push, and it fails when it runs
  if (pushed.includes(undefined)) {
    return {is_failed: true};
  }

  // A push of more than 520 bytes fails
  if (!!pushed.find(n => n.length > maxStackElementByteLength)) {
    return {is_failed: true};
  }

  const final = [...stack, ...pushed];

  // Pushes only add to the stack, so it is largest at the end
  if (final.length > maxStackElementsCount) {
    return {is_failed: true};
  }

  return {stack: final};
};
