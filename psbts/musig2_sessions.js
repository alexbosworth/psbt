const {checkFeeRate} = require('./../checks');
const decodePsbt = require('./decode_psbt');
const globalXpubChainCodes = require('./global_xpub_chain_codes');
const {defaultSigHashType} = require('./constants');
const {defaultTapSigHashType} = require('./../signatures/constants');
const {legacyTransactionComponents} = require('./../transactions');
const {isSignedMusig2Session} = require('./../spends');
const {musig2Spends} = require('./../spends');
const {sigHashAnyoneCanPay} = require('./constants');
const {tapSigHashTypes} = require('./constants');
const {spentOutputs} = require('./../spends');
const {taprootOutputKey} = require('./../utxos');
const {taprootSharedHashes} = require('./../sighash');
const {taprootSignatureHash} = require('./../sighash');
const {transactionParts} = require('./../sighash');

const bufferAsHex = buffer => buffer.toString('hex');
const byteLengthOf = hex => hexAsBuffer(hex).length;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const {isArray} = Array;
const isRepeated = keys => new Set(keys).size !== keys.length;
const participantsOf = input => input.musig2_participants || [];
const isSigningAll = n => !n || n === defaultSigHashType;
const isTaprootSigHash = n => !n || tapSigHashTypes.includes(n);

/** Get the BIP 373 MuSig2 signing sessions of the inputs of a PSBT

  A session has what a MuSig2 signer needs to make a nonce and a partial
  signature, which are then added with updatePsbt. Signed sessions are left
  out.

  Sighash types and the fee are checked as signPsbt checks them.

  {
    [allowed_sighash_types]: [<Also Allow Signing With Sighash Type Number>]
    [max_fee_tokens_per_vbyte]: <Maximum Fee Tokens Per Virtual Byte Number>
    psbt: <BIP 174 Encoded PSBT Hex String>
  }

  @throws
  <Get MuSig2 Sessions Error>

  @returns
  {
    sessions: [{
      aggregate_key: <Tweaked Aggregate Compressed Public Key Hex String>
      is_internal_key: <Signs as the Internal Key With a Taproot Tweak Bool>
      [leaf_hash]: <Spent Taproot Leaf Hash Hex String>
      message: <Signature Hash to Sign Hex String>
      partial_signatures: [{
        partial_signature: <Partial Signature Hex String>
        participant_key: <Participant Compressed Public Key Hex String>
      }]
      participant_keys: [<Participant Compressed Public Key Hex String>]
      public_key: <X Only Key That the Signature Signs For Hex String>
      public_nonces: [{
        participant_key: <Participant Compressed Public Key Hex String>
        public_nonce: <Public Nonce Hex String>
      }]
      [root_hash]: <Script Tree Root Hash of the Taproot Tweak Hex String>
      tweaks: [{
        is_xonly: <Tweak Is X Only Bool>
        tweak: <Tweak Hex String>
      }]
      vin: <Input Index Number>
    }]
  }
*/
module.exports = args => {
  const allowed = args.allowed_sighash_types;
  const decoded = decodePsbt({psbt: args.psbt});

  const {chain_codes} = globalXpubChainCodes(decoded);
  const sessions = [];

  if (allowed !== undefined && !isArray(allowed)) {
    throw new Error('ExpectedArrayOfAllowedSigHashTypesToGetMusig2Sessions');
  }

  // Signatures that do not commit to the whole transaction must be allowed
  const isAllowed = n => isSigningAll(n) || (allowed || []).includes(n);

  const transaction = legacyTransactionComponents({
    transaction: decoded.unsigned_transaction,
  });

  const parts = transactionParts({transaction});

  const {spent} = spentOutputs({transaction, inputs: decoded.inputs});

  const hashes = taprootSharedHashes({parts, spent});

  decoded.inputs.forEach((input, vin) => {
    const {output_key} = taprootOutputKey({script: spent[vin].script});

    // Only taproot inputs that are not final have sessions to sign
    if (!output_key || input.final_scriptwitness !== undefined) {
      return;
    }

    // PSBT fields are keyed by participant, so a key cannot sign twice
    if (!!participantsOf(input).find(n => isRepeated(n.participant_keys))) {
      throw new Error('UnsupportedRepeatedMusig2ParticipantKey');
    }

    const hasSigHash = input.sighash_type !== undefined;

    const sighash = hasSigHash ? input.sighash_type : defaultTapSigHashType;

    const spends = musig2Spends({chain_codes, input, output_key});

    spends.sessions.forEach(session => {
      // Exit early when the session already has its signature
      if (isSignedMusig2Session({input, session})) {
        return;
      }

      // A field is for the session when it has the session's keys
      const isForSession = n => n.aggregate_key === session.aggregate_key &&
        n.leaf_hash === session.leaf_hash;

      // Only the session's participants give its nonces and signatures
      const isFromParticipant = n => {
        return session.participant_keys.includes(n.participant_key);
      };

      // The sighash type of the input has to be allowed to sign the input
      if (!isAllowed(input.sighash_type)) {
        throw new Error('ExpectedAllowedSigHashTypeToGetMusig2Sessions');
      }

      // BIP 341 fails a signature with a sighash type it does not define
      if (!isTaprootSigHash(input.sighash_type)) {
        throw new Error('UnsupportedSigHashTypeToGetMusig2Sessions');
      }

      const {hash} = taprootSignatureHash({
        hashes,
        parts,
        sighash,
        vin,
        leaf_hash: session.leaf_hash,
        spent: spent[vin],
      });

      // A key spend session has no leaf hash
      const isKeySpend = session.leaf_hash === undefined;

      const leaf = isKeySpend ? {} : {leaf_hash: session.leaf_hash};

      const rootHash = input.taproot_root_hash;

      // The taproot tweak of an internal key commits to the script tree root
      const hasRoot = session.is_internal_key && rootHash !== undefined;

      const root = hasRoot ? {root_hash: rootHash} : {};

      return sessions.push({
        vin,
        is_one_input: !!(sighash & sigHashAnyoneCanPay),
        ...leaf,
        ...root,
        aggregate_key: session.aggregate_key,
        is_internal_key: session.is_internal_key,
        message: bufferAsHex(hash),
        partial_signatures: (input.musig2_partial_signatures || [])
          .filter(isForSession)
          .filter(isFromParticipant)
          .map(n => ({
            partial_signature: n.partial_signature,
            participant_key: n.participant_key,
          })),
        participant_keys: session.participant_keys,
        public_key: session.public_key,
        public_nonces: (input.musig2_public_nonces || [])
          .filter(isForSession)
          .filter(isFromParticipant)
          .map(n => ({
            participant_key: n.participant_key,
            public_nonce: n.public_nonce,
          })),
        tweaks: session.tweaks.map(n => ({
          is_xonly: n.is_xonly,
          tweak: bufferAsHex(n.tweak),
        })),
      });
    });

    return;
  });

  // A signature of only its own input does not commit to the other amounts
  const isAmountsSigned = !!sessions.length &&
    !sessions.find(n => n.is_one_input);

  // The fee is checked when the output that every input spends is known
  checkFeeRate({
    spent,
    inputs: decoded.inputs,
    is_amounts_signed: isAmountsSigned,
    max_fee_tokens_per_vbyte: args.max_fee_tokens_per_vbyte,
    outputs: transaction.outputs,
    vsize: byteLengthOf(decoded.unsigned_transaction),
  });

  return {sessions: sessions.map(({is_one_input, ...session}) => session)};
};
