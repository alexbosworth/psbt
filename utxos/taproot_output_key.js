const {taprootWitnessVersion} = require('./constants');
const witnessProgram = require('./witness_program');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');

/** Get the output key of a taproot output script

  A taproot output script is a version 1 witness program of a 32 byte key

  {
    [script]: <Output Script Hex String>
  }

  @returns
  {
    [output_key]: <Taproot Output X Only Public Key Hex String>
  }
*/
module.exports = ({script}) => {
  // Exit early when there is no output script
  if (script === undefined) {
    return {};
  }

  const {program, version} = witnessProgram({script: hexAsBuffer(script)});

  const isTaprootVersion = version === taprootWitnessVersion;

  // Exit early when the script is not a taproot output script
  if (!isTaprootVersion || program.length !== xOnlyKeyByteLength) {
    return {};
  }

  return {output_key: bufferAsHex(program)};
};
