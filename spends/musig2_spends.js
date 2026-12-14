const aggregateChildTweaks = require('./aggregate_child_tweaks');
const {aggregateKeys} = require('./../musig2');
const hash160 = require('./hash160');
const {musig2ChainCode} = require('./../bip32/constants');
const paidLeafScripts = require('./paid_leaf_scripts');
const taprootTweak = require('./../utxos/taproot_tweak');

const bufferAsHex = buffer => buffer.toString('hex');
const fingerprintOf = key => bufferAsHex(hash160({data: key}).subarray(0, 4));
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const isXOnly = key => key.length === 64;
const xOnlyOf = key => bufferAsHex(key.subarray(1));

/** Find the MuSig2 signing sessions of a taproot input, as BIP 373 describes

  {
    [chain_codes]: <Chain Codes Hex By Compressed Public Key Hex Map Object>
    input: {
      [bip32_derivations]: [{
        fingerprint: <Key Origin Fingerprint Hex String>
        [path]: <BIP 32 Derivation Path String>
        public_key: <Public Key Hex String>
      }]
      [musig2_participants]: [{
        aggregate_key: <Aggregate Compressed Public Key Hex String>
        participant_keys: [<Participant Compressed Public Key Hex String>]
      }]
      [taproot_internal_key]: <Internal X Only Public Key Hex String>
      [taproot_leaf_scripts]: [{
        control_block: <Taproot Control Block Hex String>
        script: <Leaf Script Hex String>
        version: <Leaf Version Number>
      }]
      [taproot_root_hash]: <Script Tree Merkle Root Hex String>
    }
    output_key: <Taproot Output X Only Public Key Hex String>
  }

  @returns
  {
    sessions: [{
      aggregate_key: <Tweaked Aggregate Compressed Public Key Hex String>
      is_internal_key: <Signs as the Internal Key With a Taproot Tweak Bool>
      [leaf_hash]: <Spent Leaf Hash Hex String>
      participant_keys: [<Participant Compressed Public Key Hex String>]
      public_key: <X Only Key That the Signature Signs For Hex String>
      tweaks: [{
        is_xonly: <Tweak Is X Only Bool>
        tweak: <Tweak Buffer Object>
      }]
    }]
  }
*/
module.exports = ({chain_codes, input, output_key}) => {
  const sessions = new Map();

  // BIP 328 is used unless global xpubs give the aggregate key's chain codes
  const chainCodesOf = key => {
    return (chain_codes || new Map()).get(key) || [musig2ChainCode];
  };

  const {leaf_scripts} = paidLeafScripts({
    output_key,
    leaf_scripts: input.taproot_leaf_scripts || [],
  });

  // Taproot key origins have x only keys
  const origins = (input.bip32_derivations || []).filter(n => {
    return isXOnly(n.public_key) && n.path !== undefined;
  });

  (input.musig2_participants || []).forEach(participants => {
    const keys = participants.participant_keys;

    // Each participant gives one nonce and one partial signature
    if (!keys.length || new Set(keys).size !== keys.length) {
      return;
    }

    const {point} = aggregateKeys({
      public_keys: keys.map(hexAsBuffer),
      tweaks: [],
    });

    // The participants have to aggregate to their aggregate key
    if (bufferAsHex(point) !== participants.aggregate_key) {
      return;
    }

    const fingerprint = fingerprintOf(point);

    // Keys are the aggregate key and keys derived from it
    const derived = origins
      .filter(n => n.fingerprint === fingerprint)
      .map(origin => {
        const {tweaks} = aggregateChildTweaks({
          aggregate_key: point,
          chain_codes: chainCodesOf(participants.aggregate_key),
          path: origin.path,
          public_key: origin.public_key,
        });

        // Exit early when the origin's key is not derived from the aggregate
        if (!tweaks) {
          return null;
        }

        return {
          key: origin.public_key,
          tweaks: tweaks.map(tweak => ({tweak, is_xonly: false})),
        };
      })
      .filter(n => !!n);

    const keyPaths = [{key: xOnlyOf(point), tweaks: []}, ...derived];

    // A session is added for each way that a key spends the input
    const add = session => {
      const tweaked = aggregateKeys({
        public_keys: keys.map(hexAsBuffer),
        tweaks: session.tweaks,
      });

      // Fields are keyed by the tweaked aggregate key, as Bitcoin Core does
      const aggregateKey = bufferAsHex(tweaked.point);

      // The tweaked key has to be the key that the signature signs for
      if (xOnlyOf(tweaked.point) !== session.public_key) {
        return;
      }

      const id = `${aggregateKey}:${session.leaf_hash || ''}`;

      // The first way to spend wins, since its fields have the same keys
      if (sessions.has(id)) {
        return;
      }

      return sessions.set(id, {
        aggregate_key: aggregateKey,
        is_internal_key: !!session.is_internal_key,
        leaf_hash: session.leaf_hash,
        participant_keys: keys,
        public_key: session.public_key,
        tweaks: session.tweaks,
      });
    };

    keyPaths.forEach(({key, tweaks}) => {
      // A key that is the output key signs a key spend as it is
      if (key === output_key) {
        add({tweaks, public_key: output_key});
      }

      // A key that is the internal key is tweaked to sign a key spend
      if (key === input.taproot_internal_key) {
        const {tweak} = taprootTweak({
          internal_key: hexAsBuffer(key),
          merkle_root: input.taproot_root_hash,
        });

        add({
          is_internal_key: true,
          public_key: output_key,
          tweaks: [...tweaks, {tweak, is_xonly: true}],
        });
      }

      // A key that a leaf script checks signs a script spend of the leaf
      leaf_scripts.filter(n => n.keys.includes(key)).forEach(leaf => {
        return add({tweaks, leaf_hash: leaf.leaf_hash, public_key: key});
      });

      return;
    });

    return;
  });

  return {sessions: [...sessions.values()]};
};
