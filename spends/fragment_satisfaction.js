const {finalSequence} = require('./../psbts/constants');
const {lockTimeThreshold} = require('./../psbts/constants');
const {minRelativeLockVersion} = require('./../psbts/constants');
const {preimageByteLength} = require('./../script/constants');
const {sequenceDisableFlag} = require('./../psbts/constants');
const {sequenceTypeFlag} = require('./../psbts/constants');
const {sequenceValueMask} = require('./../psbts/constants');

const emptySignature = Buffer.alloc(0);

/** Get the witness elements that satisfy a miniscript fragment of a leaf

  Keys are satisfied with exactly the required count of valid signatures,
  and empty signatures for their other keys. A hashlock is satisfied with a
  32 byte preimage of its hash. A timelock adds no elements, and is satisfied
  when the transaction's sequence or lock time meets it, as BIP 68, BIP 112
  and BIP 65 check it.

  {
    fragment: {
      [after]: <Absolute Timelock Number>
      [hash]: <Hashlock Hash Hex String>
      [hash_function]: <Hashlock Hash Function Name String>
      [keys]: [<X Only Public Key Hex String>]
      [older]: <Relative Timelock Number>
      [required]: <Required Signatures Count Number>
    }
    leaf_hash: <Taproot Leaf Hash Hex String>
    locktime: <Transaction Lock Time Number>
    preimages: <Preimages By Hash Function and Hash Hex Map Object>
    sequence: <Input Sequence Number>
    signatures: <Valid Signatures By Public Key and Leaf Hash Map Object>
    version: <Transaction Version Number>
  }

  @returns
  {
    [elements]: [<Witness Stack Element Buffer Object>]
    [unmet]: <Error Name For an Unmet Fragment String>
  }
*/
module.exports = args => {
  // Keys are satisfied by exactly the required count of valid signatures
  if (!!args.fragment.keys) {
    // The first key checks the top element, so the last key's goes in first
    const signatures = args.fragment.keys.toReversed().map(key => {
      return args.signatures.get(`${key}:${args.leaf_hash}`);
    });

    // Only the required count of signatures is used, other keys get none
    const signed = signatures.flatMap((n, i) => !!n ? [i] : []);

    const used = signed.slice(0, args.fragment.required);

    // Exit early when there are not enough valid signatures for the keys
    if (used.length < args.fragment.required) {
      return {unmet: 'ExpectedMoreTaprootLeafSignaturesToFinalizeInput'};
    }

    const elements = signatures.map((signature, i) => {
      return used.includes(i) ? signature : emptySignature;
    });

    return {elements};
  }

  // A relative timelock is met by the sequence of the input
  if (!!args.fragment.older) {
    const isDisabled = !!(args.sequence & sequenceDisableFlag);
    const isEnforced = args.version >= minRelativeLockVersion;
    const lockType = args.fragment.older & sequenceTypeFlag;
    const lockValue = args.fragment.older & sequenceValueMask;

    const isLong = (args.sequence & sequenceValueMask) >= lockValue;
    const isSameType = (args.sequence & sequenceTypeFlag) === lockType;

    const isMet = isEnforced && !isDisabled && isSameType && isLong;

    // Exit early when the sequence of the input does not meet the timelock
    if (!isMet) {
      return {unmet: 'ExpectedSequenceForTaprootLeafTimelockToFinalizeInput'};
    }

    return {elements: []};
  }

  // An absolute timelock is met by the lock time of the transaction
  if (!!args.fragment.after) {
    const isFinal = args.sequence === finalSequence;
    const isHeight = args.fragment.after < lockTimeThreshold;
    const isLate = args.locktime >= args.fragment.after;

    const isSameType = (args.locktime < lockTimeThreshold) === isHeight;

    const isMet = !isFinal && isSameType && isLate;

    // Exit early when the lock time of the transaction does not meet it
    if (!isMet) {
      return {unmet: 'ExpectedLockTimeForTaprootLeafTimelockToFinalizeInput'};
    }

    return {elements: []};
  }

  const id = `${args.fragment.hash_function}:${args.fragment.hash}`;

  const preimage = args.preimages.get(id);

  // A hashlock is satisfied by a 32 byte preimage of its hash
  if (!preimage || preimage.length !== preimageByteLength) {
    return {unmet: 'ExpectedPreimageForTaprootLeafHashlockToFinalizeInput'};
  }

  return {elements: [preimage]};
};
