const {OP_CHECKLOCKTIMEVERIFY} = require('bitcoin-ops');
const {OP_CHECKSEQUENCEVERIFY} = require('bitcoin-ops');
const {OP_CHECKSIG} = require('bitcoin-ops');
const {OP_CHECKSIGVERIFY} = require('bitcoin-ops');
const {OP_EQUAL} = require('bitcoin-ops');
const {OP_EQUALVERIFY} = require('bitcoin-ops');
const {OP_HASH160} = require('bitcoin-ops');
const {OP_HASH256} = require('bitcoin-ops');
const {OP_NUMEQUAL} = require('bitcoin-ops');
const {OP_NUMEQUALVERIFY} = require('bitcoin-ops');
const {OP_RIPEMD160} = require('bitcoin-ops');
const {OP_SHA256} = require('bitcoin-ops');
const {OP_SIZE} = require('bitcoin-ops');
const {OP_VERIFY} = require('bitcoin-ops');

const {hashLockSizes} = require('./constants');
const {maxMultiKeysCount} = require('./constants');
const {opCheckSigAdd} = require('./constants');
const {preimageByteLength} = require('./constants');
const pushedNumber = require('./pushed_number');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const bufferAsHex = buffer => buffer.toString('hex');
const hashLockFunctions = {
  [OP_HASH160]: 'hash160',
  [OP_HASH256]: 'hash256',
  [OP_RIPEMD160]: 'ripemd160',
  [OP_SHA256]: 'sha256',
};
const hashLockTokensCount = 6;
const lockOpcodes = [OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY];
const opcodeOf = token => !token ? undefined : token.opcode;

/** Match the miniscript fragment that starts at a token of a tapscript

  A fragment is a key checked with OP_CHECKSIG or OP_CHECKSIGVERIFY, k of n
  keys checked with OP_CHECKSIGADD (multi_a), a relative or an absolute
  timelock (older or after), or a hashlock of a 32 byte preimage (sha256,
  hash256, ripemd160 or hash160). A verify fragment checks its condition and
  leaves nothing, and another fragment leaves its result on the stack.

  {
    start: <Starting Token Index Number>
    tokens: [{
      [data]: <Pushed Data Buffer Object>
      opcode: <Opcode Number>
      raw: <Opcode and Pushed Data Buffer Object>
    }]
  }

  @returns
  {
    [fragment]: {
      [after]: <Absolute Timelock Number>
      [hash]: <Hashlock Hash Hex String>
      [hash_function]: <Hashlock Hash Function Name String>
      [keys]: [<X Only Public Key Hex String>]
      [older]: <Relative Timelock Number>
      [required]: <Required Signatures Count Number>
    }
    [is_verify]: <Fragment Leaves Nothing Bool>
    [next]: <Token Index After the Fragment Number>
  }
*/
module.exports = ({start, tokens}) => {
  const isKey = n => !!n && !!n.data && n.data.length === xOnlyKeyByteLength;
  const numberOf = n => !n ? undefined : pushedNumber({script: n.raw}).number;

  const isAddedKey = i => {
    return isKey(tokens[i]) && opcodeOf(tokens[i + 1]) === opCheckSigAdd;
  };

  // No fragment is longer than a hashlock, so only those tokens are read
  const nearby = tokens.slice(start, start + hashLockTokensCount);

  const [first, second, third, fourth, fifth, sixth] = nearby;

  // A key checked with OP_CHECKSIGVERIFY signs before the script goes on
  if (isKey(first) && opcodeOf(second) === OP_CHECKSIGVERIFY) {
    return {
      fragment: {keys: [bufferAsHex(first.data)], required: 1},
      is_verify: true,
      next: start + 2,
    };
  }

  // A key checked with OP_CHECKSIG signs alone, or is the first of k of n
  if (isKey(first) && opcodeOf(second) === OP_CHECKSIG) {
    const keys = [bufferAsHex(first.data)];

    let next = start + 2;

    // The other keys of k of n keys add their checks with OP_CHECKSIGADD
    while (isAddedKey(next)) {
      keys.push(bufferAsHex(tokens[next].data));

      next += 2;
    }

    // A key checked alone with OP_CHECKSIG ends the script
    if (keys.length === 1 && next === tokens.length) {
      return {next, fragment: {keys, required: 1}, is_verify: false};
    }

    const required = numberOf(tokens[next]);
    const sumCheck = opcodeOf(tokens[next + 1]);

    const isRequiredCount = !!required && required <= keys.length;
    const isVerify = sumCheck === OP_NUMEQUALVERIFY;

    // The count of signatures is checked with OP_NUMEQUAL or its verify form
    if (!isVerify && sumCheck !== OP_NUMEQUAL) {
      return {};
    }

    // Exit early when the keys do not require from 1 to n signatures
    if (!isRequiredCount || keys.length > maxMultiKeysCount) {
      return {};
    }

    return {fragment: {keys, required}, is_verify: isVerify, next: next + 2};
  }

  const lock = opcodeOf(second);

  const isLock = lockOpcodes.includes(lock);

  // A timelock checks a number with OP_CHECKSEQUENCEVERIFY or CLTV
  if (!!numberOf(first) && isLock) {
    const isRelative = lock === OP_CHECKSEQUENCEVERIFY;
    const isVerify = opcodeOf(third) === OP_VERIFY;
    const number = numberOf(first);

    return {
      fragment: isRelative ? {older: number} : {after: number},
      is_verify: isVerify,
      next: start + (isVerify ? 3 : 2),
    };
  }

  const check = opcodeOf(sixth);
  const hashFunction = hashLockFunctions[opcodeOf(fourth)];

  const isHashCheck = check === OP_EQUAL || check === OP_EQUALVERIFY;
  const isSize = opcodeOf(first) === OP_SIZE;
  const size = hashLockSizes[hashFunction];

  const isHash = !!fifth && !!fifth.data && fifth.data.length === size;
  const isPreimageSize = numberOf(second) === preimageByteLength;
  const isSizeVerify = opcodeOf(third) === OP_EQUALVERIFY;

  // A hashlock checks that a preimage is 32 bytes and then checks its hash
  if (!isSize || !isPreimageSize || !isSizeVerify || !isHash || !isHashCheck) {
    return {};
  }

  return {
    fragment: {hash: bufferAsHex(fifth.data), hash_function: hashFunction},
    is_verify: check === OP_EQUALVERIFY,
    next: start + hashLockTokensCount,
  };
};
