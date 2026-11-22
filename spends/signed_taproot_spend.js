const {taprootAnnexTag} = require('./../psbts/constants');
const {taprootLeafHash} = require('./../utxos');
const {taprootLeafVersionMask} = require('./../psbts/constants');
const {tapscriptFragments} = require('./../script');
const {tapscriptLeafVersion} = require('./../psbts/constants');

const bufferAsHex = buffer => buffer.toString('hex');
const keySpendStackLength = 1;
const leafElementsCount = 2;

/** Find the signatures and preimages in a signed taproot input's witness

  A key spend has its signature alone. A script spend has the elements of a
  leaf script that is the miniscript and_v of keys, k of n keys, timelocks
  and hashlocks, then the leaf script and its control block. Each key has a
  signature or an empty element, and each hashlock has its preimage. A
  witness with an annex is not supported.

  {
    stack: [<Witness Stack Element Buffer Object>]
  }

  @throws
  <UnsupportedTransactionSpendType Error>

  @returns
  {
    [key_spend_sig]: <Taproot Key Spend Signature Hex String>
    [leaf_scripts]: [{
      control_block: <Taproot Control Block Hex String>
      script: <Leaf Script Hex String>
    }]
    [preimages]: [{
      hash: <Hashlock Hash Hex String>
      hash_function: <Hashlock Hash Function Name String>
      preimage: <Preimage Hex String>
    }]
    [script_signatures]: [{
      leaf_hash: <Taproot Leaf Hash Hex String>
      public_key: <Leaf Script X Only Public Key Hex String>
      signature: <Taproot Script Spend Signature Hex String>
    }]
  }
*/
module.exports = ({stack}) => {
  // A key spend has a single element, its signature
  if (stack.length === keySpendStackLength) {
    return {key_spend_sig: bufferAsHex(stack[0])};
  }

  // A script spend ends with its leaf script and its control block
  if (stack.length < leafElementsCount) {
    throw new Error('UnsupportedTransactionSpendType');
  }

  const controlBlock = stack.at(-1);

  // An annex is the last element when it starts with the annex tag
  if (controlBlock[0] === taprootAnnexTag) {
    throw new Error('UnsupportedTransactionSpendType');
  }

  const script = bufferAsHex(stack.at(-leafElementsCount));
  const elements = stack.slice(0, -leafElementsCount);
  const version = controlBlock[0] & taprootLeafVersionMask;

  const {fragments} = tapscriptFragments({script});

  // Only a miniscript leaf script can be spent with signatures
  if (version !== tapscriptLeafVersion || !fragments) {
    throw new Error('UnsupportedTransactionSpendType');
  }

  // The first fragment checks the top element, so the elements are reversed
  const slots = fragments.toReversed().flatMap(n => {
    // A hashlock takes the preimage of its hash
    if (!!n.hash) {
      return [{hash: n.hash, hash_function: n.hash_function}];
    }

    // Keys take a signature or an empty element, the last key's first
    return (n.keys || []).toReversed().map(key => ({public_key: key}));
  });

  // Each key and hashlock of the leaf script has exactly one element
  if (slots.length !== elements.length) {
    throw new Error('UnsupportedTransactionSpendType');
  }

  const {hash} = taprootLeafHash({script, version});

  const preimages = slots
    .map((slot, i) => ({...slot, preimage: bufferAsHex(elements[i])}))
    .filter(n => !!n.hash_function);

  // A key that did not sign has an empty element instead of a signature
  const scriptSignatures = slots
    .map((slot, i) => ({...slot, signature: bufferAsHex(elements[i])}))
    .filter(n => !!n.public_key && !!n.signature)
    .map(n => ({...n, leaf_hash: hash}));

  return {
    preimages,
    leaf_scripts: [{control_block: bufferAsHex(controlBlock), script}],
    script_signatures: scriptSignatures,
  };
};
