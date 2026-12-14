const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {checkFeeRate} = require('./../checks');
const decodePsbt = require('./decode_psbt');
const globalXpubChainCodes = require('./global_xpub_chain_codes');
const {defaultSigHashType} = require('./constants');
const {ecdsaSigHashTypes} = require('./constants');
const {encodeSignature} = require('./../signatures');
const {hash160} = require('./../spends');
const {inputSignatureHash} = require('./../sighash');
const {inputSpend} = require('./../spends');
const {isSignedMusig2Session} = require('./../spends');
const {leafSigningKeys} = require('./../spends');
const {legacyTransactionComponents} = require('./../transactions');
const {musig2Contributions} = require('./../spends');
const {musig2Signatures} = require('./../spends');
const {musig2Spends} = require('./../spends');
const {lowRSignature} = require('./../signatures');
const networks = require('./networks');
const {scriptSigningKeys} = require('./../spends');
const {signableMusig2Sessions} = require('./../spends');
const {signedMusig2Sessions} = require('./../spends');
const {sigHashAnyoneCanPay} = require('./constants');
const {defaultTapSigHashType} = require('./../signatures/constants');
const {sigHashOutputTypeMask} = require('./constants');
const {sigHashSingle} = require('./constants');
const {tapSigHashTypes} = require('./constants');
const {spentOutputs} = require('./../spends');
const {taprootOutputKey} = require('./../utxos');
const {taprootSharedHashes} = require('./../sighash');
const {taprootSignatureHash} = require('./../sighash');
const {taprootSignature} = require('./../spends');
const {taprootSighashType} = require('./../signatures');
const {taprootSigningKey} = require('./../spends');
const {taprootTweakedKey} = require('./../signatures');
const {transactionParts} = require('./../sighash');
const updatePsbt = require('./update_psbt');
const {witnessSharedHashes} = require('./../sighash');

const bufferAsHex = buffer => buffer.toString('hex');
const byteLengthOf = hex => hexAsBuffer(hex).length;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const {isArray} = Array;
const isAnyoneCanPay = hex => {
  const {hash_type} = taprootSighashType({signature: hexAsBuffer(hex)});

  return !!(hash_type & sigHashAnyoneCanPay);
};
const isOneInputSigHash = n => !!(n & sigHashAnyoneCanPay);
const isSigningAll = n => !n || n === defaultSigHashType;
const isSingle = n => (n & sigHashOutputTypeMask) === sigHashSingle;
const isRepeated = keys => new Set(keys).size !== keys.length;
const isTaprootSigHash = n => !n || tapSigHashTypes.includes(n);
const signedBy = n => n.signature;
const xOnlyOf = publicKey => publicKey.subarray(1, 33);

// Sign with signing keys, adding each private key made to the secrets
const signWithKeys = ({args, secrets}) => {
  const keys = new Map();
  const musig2Nonces = [];
  const musig2Signed = [];
  const musig2Partials = [];
  const signatures = [];
  const taprootKeys = new Map();
  const taprootSignatures = [];
  const tweakedKeys = new Map();

  if (!isArray(args.signing_keys)) {
    throw new Error('ExpectedSigningKeysToSignPsbt');
  }

  const allowed = args.allowed_sighash_types;

  if (allowed !== undefined && !isArray(allowed)) {
    throw new Error('ExpectedArrayOfAllowedSigHashTypesToSignPsbt');
  }

  // Signatures that do not commit to the whole transaction must be allowed
  const isAllowed = n => isSigningAll(n) || (allowed || []).includes(n);

  // Signing keys are decoded for the network, or bitcoin when it is unknown
  const network = networks[args.network] || networks.bitcoin;

  // Index the signing keys by their public keys and their public key hashes
  args.signing_keys.forEach(wif => {
    const wifKey = decodeWif({network, wif});

    const point = pointFromScalar(wifKey.private_key, wifKey.is_compressed);

    const key = {
      private_key: wifKey.private_key,
      public_key: Buffer.from(point),
    };

    secrets.push(key.private_key);

    keys.set(bufferAsHex(key.public_key), key);
    keys.set(bufferAsHex(hash160({data: key.public_key})), key);

    // A taproot key is the x coordinate of a public key
    taprootKeys.set(bufferAsHex(xOnlyOf(key.public_key)), key);

    return;
  });

  const decoded = decodePsbt({psbt: args.psbt});

  const {chain_codes} = globalXpubChainCodes(decoded);

  // The unsigned transaction is parsed once for all of the inputs
  const transaction = legacyTransactionComponents({
    transaction: decoded.unsigned_transaction,
  });

  // The signed parts of the transaction are serialized once for all inputs
  const parts = transactionParts({transaction});

  // The hashes that witness signature hashes share are calculated once
  const hashes = witnessSharedHashes({parts});

  // The outputs that inputs spend, parsing each previous transaction once
  const {spent} = spentOutputs({transaction, inputs: decoded.inputs});

  // The hashes that taproot signature hashes share are calculated once
  const taprootHashes = taprootSharedHashes({parts, spent});

  // The output keys of the taproot outputs that inputs spend
  const outputKeys = spent.map(({script}) => taprootOutputKey({script}));

  // Signing keys are tweaked once as internal keys when inputs spend taproot
  if (!!outputKeys.find(n => !!n.output_key)) {
    taprootKeys.forEach(key => {
      const tweaked = taprootTweakedKey({private_key: key.private_key});

      secrets.push(tweaked.private_key);

      return tweakedKeys.set(tweaked.output_key, tweaked);
    });
  }

  decoded.inputs.forEach((input, vin) => {
    const {output_key} = outputKeys[vin];

    // A finalized input is complete and is not signed again
    if (input.final_scriptsig !== undefined) {
      return;
    }

    if (input.final_scriptwitness !== undefined) {
      return;
    }

    // A taproot input is signed with a key spend or with its leaf scripts
    if (!!output_key) {
      // Exit early when the input already has a key spend signature
      if (input.taproot_key_spend_sig !== undefined) {
        return;
      }

      const {private_key} = taprootSigningKey({
        input,
        output_key,
        keys: taprootKeys,
        tweaked: tweakedKeys,
      });

      // A key spend is signed when a signing key signs for the output key
      if (!!private_key) {
        // The sighash type of the input has to be allowed to sign the input
        if (!isAllowed(input.sighash_type)) {
          throw new Error('ExpectedAllowedSigHashTypeToSignInput');
        }

        const {signature} = taprootSignature({
          parts,
          private_key,
          vin,
          hashes: taprootHashes,
          sighash_type: input.sighash_type,
          spent: spent[vin],
        });

        return taprootSignatures.push({vin, key_spend_sig: signature});
      }

      const {keys: leafKeys} = leafSigningKeys({
        input,
        output_key,
        keys: taprootKeys,
      });

      // The sighash type of the input has to be allowed to sign the input
      if (!!leafKeys.length && !isAllowed(input.sighash_type)) {
        throw new Error('ExpectedAllowedSigHashTypeToSignInput');
      }

      // Each signing key signs for the leaf that checks it
      const scriptSignatures = leafKeys.map(key => {
        const {signature} = taprootSignature({
          parts,
          vin,
          hashes: taprootHashes,
          leaf_hash: key.leaf_hash,
          private_key: key.private_key,
          sighash_type: input.sighash_type,
          spent: spent[vin],
        });

        return {
          signature,
          leaf_hash: key.leaf_hash,
          public_key: key.public_key,
        };
      });

      const repeated = (input.musig2_participants || []).find(n => {
        const signs = n.participant_keys.some(key => keys.has(key));

        return signs && isRepeated(n.participant_keys);
      });

      // PSBT fields are keyed by participant, so a key cannot sign twice
      if (!!repeated) {
        throw new Error('UnsupportedRepeatedMusig2ParticipantKey');
      }

      const {sessions} = musig2Spends({chain_codes, input, output_key});

      // A MuSig2 signature hash is only calculated for a session that needs it
      const withMessage = session => {
        const hasSigHash = input.sighash_type !== undefined;

        const {hash} = taprootSignatureHash({
          vin,
          hashes: taprootHashes,
          leaf_hash: session.leaf_hash,
          parts,
          sighash: hasSigHash ? input.sighash_type : defaultTapSigHashType,
          spent: spent[vin],
        });

        return {...session, message: hash};
      };

      // Sessions that signing keys sign now, without keeping a secret nonce
      const signing = signableMusig2Sessions({input, keys, sessions}).sessions;

      // The sighash type of the input has to be allowed to sign the input
      if (!!signing.length && !isAllowed(input.sighash_type)) {
        throw new Error('ExpectedAllowedSigHashTypeToSignInput');
      }

      // A sighash type taproot does not define makes an invalid signature
      if (!!signing.length && !isTaprootSigHash(input.sighash_type)) {
        throw new Error('UnsupportedSigHashTypeToSign');
      }

      const contributions = musig2Contributions({
        input,
        keys,
        sessions: signing.map(withMessage),
      });

      contributions.public_nonces.forEach(n => {
        return musig2Nonces.push({...n, vin});
      });

      contributions.partial_signatures.forEach(n => {
        return musig2Partials.push({...n, vin});
      });

      const hasNonces = !!contributions.public_nonces.length;
      const hasPartials = !!contributions.partial_signatures.length;

      // A nonce or partial signature is for a signature of the sighash type
      if (hasNonces || hasPartials) {
        musig2Signed.push(input.sighash_type);
      }

      // The partial signatures made here are aggregated with the others
      const signed = {
        ...input,
        musig2_partial_signatures: [
          ...(input.musig2_partial_signatures || []),
          ...contributions.partial_signatures,
        ],
        musig2_public_nonces: [
          ...(input.musig2_public_nonces || []),
          ...contributions.public_nonces,
        ],
        taproot_script_signatures: [
          ...(input.taproot_script_signatures || []),
          ...scriptSignatures,
        ],
      };

      // Sessions where every participant has a partial signature
      const complete = signedMusig2Sessions({sessions, input: signed});

      // A session that already has its signature is not hashed again, since
      // its sighash can need outputs that this signer does not know
      const unsigned = complete.sessions.filter(session => {
        return !isSignedMusig2Session({input, session});
      });

      // A session whose sighash this signer can't hash is left to finalize,
      // like a default sighash with another input's spent output unknown
      const hashed = unsigned.map(session => {
        try {
          return withMessage(session);
        } catch (err) {
          return null;
        }
      });

      const aggregated = musig2Signatures({
        input: signed,
        sessions: hashed.filter(n => !!n),
      });

      const allScriptSignatures = [
        ...scriptSignatures,
        ...aggregated.script_signatures,
      ];

      // Exit early when there are no signatures for the input
      if (!aggregated.key_spend_sig && !allScriptSignatures.length) {
        return;
      }

      return taprootSignatures.push({
        vin,
        key_spend_sig: aggregated.key_spend_sig,
        script_signatures: allScriptSignatures,
      });
    }

    const spend = inputSpend({input, spent: spent[vin]});

    // Exit early when the input is not a kind of input that can be signed
    if (!spend.script) {
      return;
    }

    const inScript = scriptSigningKeys({
      keys,
      is_witness: spend.is_witness,
      script: spend.script,
    });

    // Keys that already signed the input keep their existing signatures
    const signingKeys = inScript.keys.filter(key => {
      const publicKey = bufferAsHex(key.public_key);

      return !(input.partial_sig || []).find(n => n.public_key === publicKey);
    });

    if (!signingKeys.length) {
      return;
    }

    // A legacy input's spent output is only verified by its full transaction
    if (!spend.is_witness && !input.non_witness_utxo) {
      throw new Error('ExpectedNonWitnessUtxoToSignLegacyInput');
    }

    // A witness signature commits to the tokens of the output being spent
    if (!!spend.is_witness && spend.tokens === undefined) {
      throw new Error('ExpectedUtxoToSignWitnessInput');
    }

    const hasSigHash = input.sighash_type !== undefined;

    // The signature hash type is chosen once, to hash and to encode with
    const sighash = hasSigHash ? input.sighash_type : defaultSigHashType;

    // The sighash type of the input has to be allowed to sign the input
    if (!isAllowed(sighash)) {
      throw new Error('ExpectedAllowedSigHashTypeToSignInput');
    }

    if (!ecdsaSigHashTypes.includes(sighash)) {
      throw new Error('UnsupportedSigHashTypeToSign');
    }

    // Without an output at its index, a legacy input would sign the number 1
    // and a witness input would sign no outputs, so any outputs could be used
    if (isSingle(sighash) && !transaction.outputs[vin]) {
      throw new Error('ExpectedOutputForInputSigningWithSigHashSingle');
    }

    // The hash to sign for the input is calculated once for all of its keys
    const {hash} = inputSignatureHash({
      hashes,
      parts,
      sighash,
      vin,
      is_witness: spend.is_witness,
      script: spend.script,
      tokens: spend.tokens,
    });

    signingKeys.forEach(key => {
      const signed = lowRSignature({hash, private_key: key.private_key});

      const signature = encodeSignature({
        flag: sighash,
        signature: bufferAsHex(signed.signature),
      });

      return signatures.push({
        vin,
        hash_type: sighash,
        public_key: bufferAsHex(key.public_key),
        signature: bufferAsHex(signature),
      });
    });

    return;
  });

  const madeTaprootSignatures = taprootSignatures.flatMap(n => {
    return [n.key_spend_sig, ...(n.script_signatures || []).map(signedBy)];
  }).filter(n => !!n);

  const hasTaprootSignatures = !!madeTaprootSignatures.length ||
    !!musig2Signed.length;

  // A signature of only its own input does not commit to the other amounts
  const isOfOneInput = !!madeTaprootSignatures.find(isAnyoneCanPay) ||
    !!musig2Signed.find(isOneInputSigHash);

  // When every signature made commits to every amount, wrong amounts fail
  const isAmountsSigned = hasTaprootSignatures && !isOfOneInput &&
    !signatures.length;

  // The fee is checked when the output that every input spends is known
  checkFeeRate({
    spent,
    inputs: decoded.inputs,
    is_amounts_signed: isAmountsSigned,
    max_fee_tokens_per_vbyte: args.max_fee_tokens_per_vbyte,
    outputs: transaction.outputs,
    vsize: byteLengthOf(decoded.unsigned_transaction),
  });

  return updatePsbt({
    signatures,
    musig2_partial_signatures: musig2Partials,
    musig2_public_nonces: musig2Nonces,
    psbt: args.psbt,
    taproot_inputs: taprootSignatures,
  });
};

/** Update a PSBT with signatures

  Inputs are signed by the signing keys that their scripts pay to. A script
  must pay to a public key, to a public key hash, or to a multisig of public
  keys. Inputs with other scripts, finalized inputs, and keys that already
  signed an input are skipped.

  A taproot input gets a key spend signature from the key of its output, or
  from its internal key tweaked with the merkle root of its script tree. A
  signing key is also tried as the internal key of an output without a script
  tree. When no signing key signs for the output key, leaf scripts get script
  spend signatures from the signing keys that they check, when they are a
  miniscript of keys, k of n keys, timelocks and hashlocks joined with and_v.
  Taproot inputs without a sighash type are signed with the default sighash
  type, and taproot inputs with a key spend signature are skipped.

  Signatures commit to the whole transaction by default. Signing an input
  whose sighash type is not SIGHASH_ALL, or the default of a taproot input,
  fails unless that sighash type is allowed, as BIP 174 requires.

  ECDSA signatures have a low R value, as Bitcoin Core makes them, so that
  they encode one byte shorter. Taproot signatures are made with new random
  data each time, as BIP 340 advises, so signing again gives another signature.

  Version 0 witness inputs are only signed with compressed public keys.

  Taproot inputs are signed with BIP 327 MuSig2 when signing keys are BIP
  373 participants that can sign without keeping a secret nonce: when every
  other participant has a nonce, or the signing keys are every participant.
  Other signers get their sessions with musig2Sessions to sign elsewhere.

  Legacy inputs need their full previous transaction and witness inputs need a
  UTXO to be signed. A taproot signature that signs every input needs the
  UTXO of every input.

  When every input has a UTXO, the fee is checked, and no signatures are
  returned when the check fails: outputs cannot spend more than the inputs, and
  the fee rate cannot be over the maximum fee rate, which is 25,000 tokens per
  vbyte unless another maximum is given. A given maximum fee rate needs the
  UTXO of every input.

  A given maximum fee rate also needs the full previous transaction of each
  input, unless every signature that this makes is a taproot signature of every
  input. Other signatures, such as ECDSA signatures and taproot signatures with
  SIGHASH_ANYONECANPAY, do not commit to the amount of every input, so a
  witness UTXO alone could claim less than its input spends. The default
  maximum fee rate only catches gross mistakes, such as a large input without
  its change output, but it trusts the amount of a witness UTXO, so it does not
  protect against a PSBT that misstates an amount. A maximum fee rate of
  Infinity does not limit the fee.

  The fee rate is measured with the size of the transaction without its
  signatures, which is never more than its signed virtual size. With the
  amounts that the PSBT gives, a signed transaction never pays over the maximum
  fee rate, but a fee rate that is just within the maximum for the signed
  transaction can be rejected: the measured fee rate is a little higher for
  witness inputs, and up to a few times higher for legacy inputs.

  The network is bitcoin, regtest, signet, testnet, or testnet4. An
  unrecognized network name is taken to be the bitcoin network.

  {
    [allowed_sighash_types]: [<Also Allow Signing With Sighash Type Number>]
    [max_fee_tokens_per_vbyte]: <Maximum Fee Tokens Per Virtual Byte Number>
    network: <Network Name String>
    psbt: <BIP 174 Encoded PSBT Hex String>
    signing_keys: [<WIF Encoded Private Key String>]
  }

  @throws
  <Sign PSBT Error>

  @returns
  {
    psbt: <BIP 174 Encoded PSBT Hex String>
  }
*/
module.exports = args => {
  const secrets = [];

  // Private keys are wiped once signing is done, whether or not it worked
  try {
    return signWithKeys({args, secrets});
  } finally {
    secrets.forEach(secret => secret.fill(0));
  }
};
