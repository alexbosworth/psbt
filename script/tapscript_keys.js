const {OP_CHECKSIG} = require('bitcoin-ops');
const {OP_CHECKSIGVERIFY} = require('bitcoin-ops');
const {scriptAsScriptElements} = require('@alexbosworth/blockchain');

const {opCheckSigAdd} = require('./constants');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const asElements = script => scriptAsScriptElements({script}).elements || [];
const {isBuffer} = Buffer;
const sigChecks = [OP_CHECKSIG, OP_CHECKSIGVERIFY, opCheckSigAdd];

/** Get the x only public keys that a tapscript checks signatures with

  A key pushed right before OP_CHECKSIG, OP_CHECKSIGVERIFY or OP_CHECKSIGADD
  is a key that the script checks a signature with. A key that a script only
  has as data is not checked.

  {
    script: <Leaf Script Hex String>
  }

  @returns
  {
    keys: [<Checked X Only Public Key Buffer Object>]
  }
*/
module.exports = ({script}) => {
  const elements = asElements(script);
  const keys = [];

  elements.forEach((element, i) => {
    // Exit early when the element is not a signature check
    if (!sigChecks.includes(element)) {
      return;
    }

    const key = elements[i - 1];

    // A signature check checks the x only key that is pushed right before it
    if (isBuffer(key) && key.length === xOnlyKeyByteLength) {
      keys.push(key);
    }

    return;
  });

  return {keys};
};
