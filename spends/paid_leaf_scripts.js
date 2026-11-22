const {taprootCommitment} = require('./../utxos');
const {taprootLeafCommitment} = require('./../utxos');
const {tapscriptFragments} = require('./../script');
const {tapscriptLeafVersion} = require('./../psbts/constants');

/** Get the leaf scripts of a taproot output that can be spent with signatures

  A leaf script can be spent with signatures when it is a tapscript that is
  the miniscript and_v of keys, k of n keys, timelocks and hashlocks, and its
  control block commits it to the output key.

  {
    leaf_scripts: [{
      control_block: <Taproot Control Block Hex String>
      script: <Leaf Script Hex String>
      version: <Leaf Version Number>
    }]
    output_key: <Taproot Output X Only Public Key Hex String>
  }

  @returns
  {
    leaf_scripts: [{
      control_block: <Taproot Control Block Hex String>
      fragments: [{
        [after]: <Absolute Timelock Number>
        [hash]: <Hashlock Hash Hex String>
        [hash_function]: <Hashlock Hash Function Name String>
        [keys]: [<X Only Public Key Hex String>]
        [older]: <Relative Timelock Number>
        [required]: <Required Signatures Count Number>
      }]
      keys: [<X Only Public Key Hex String>]
      leaf_hash: <Taproot Leaf Hash Hex String>
      script: <Leaf Script Hex String>
    }]
  }
*/
module.exports = ({leaf_scripts, output_key}) => {
  const paid = [];

  leaf_scripts.forEach(leaf => {
    // Exit early when the leaf is not a tapscript
    if (leaf.version !== tapscriptLeafVersion) {
      return;
    }

    const {fragments} = tapscriptFragments({script: leaf.script});

    // Exit early when the leaf script is not a miniscript that can be spent
    if (!fragments) {
      return;
    }

    const commitment = taprootLeafCommitment(leaf);

    const tweaked = taprootCommitment({
      internal_key: commitment.internal_key,
      merkle_root: commitment.merkle_root,
    });

    const isOutputKey = tweaked.output_key === output_key;

    // Exit early when the control block does not commit to the output key
    if (!isOutputKey || tweaked.parity !== commitment.parity) {
      return;
    }

    return paid.push({
      fragments,
      control_block: leaf.control_block,
      keys: fragments.flatMap(n => n.keys || []),
      leaf_hash: commitment.leaf_hash,
      script: leaf.script,
    });
  });

  return {leaf_scripts: paid};
};
