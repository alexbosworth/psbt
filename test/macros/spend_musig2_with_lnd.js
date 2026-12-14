const {equal} = require('node:assert').strict;
const {randomBytes} = require('node:crypto');
const {setTimeout} = require('node:timers/promises');

const {beginGroupSigningSession} = require('lightning');
const {broadcastChainTransaction} = require('lightning');
const {componentsOfTransaction} = require('@alexbosworth/blockchain');
const {createChainAddress} = require('lightning');
const {encodeBech32Address} = require('@alexbosworth/blockchain');
const {endGroupSigningSession} = require('lightning');
const {getChainTransactions} = require('lightning');
const {getPublicKey} = require('lightning');
const {idForTransaction} = require('@alexbosworth/blockchain');
const {outputScriptForAddress} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');
const {sendToChainAddress} = require('lightning');
const {updateGroupSigningSession} = require('lightning');

const {aggregateKeys} = require('./../../musig2');
const {createPsbt} = require('./../../');
const encodeWif = require('./encode_wif');
const {decodePsbt} = require('./../../');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {musig2Sessions} = require('./../../');
const {signPsbt} = require('./../../');
const {sortKeys} = require('./../../musig2');
const {taprootCommitment} = require('./../../utxos');
const {taprootLeafHash} = require('./../../utxos');
const {updatePsbt} = require('./../../');

const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const fee = 1000;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const interval = 200;
const keyFamily = 1805;
const leafVersion = 0xc0;
const maturity = 100;
const pk = key => `20${key}ac`;
const regtestPrefix = 'bcrt';
const times = 300;
const tokens = 100000;
const xOnlyOf = key => key.slice(2);

// Wait for a method to give a result, trying again until it does, and
// throwing the last error when it never does
const waitFor = async method => {
  let lastError = new Error('TimedOutWaitingForResult');

  for (let i = 0; i < times; i++) {
    try {
      const result = await method();

      if (!!result) {
        return result;
      }
    } catch (err) {
      lastError = err;
    }

    await setTimeout(interval);
  }

  throw lastError;
};

// The options of LND for the taproot tweak of a session: LND takes the
// tweak as a script root, or as a key spend of an output without scripts
const lndTweak = session => ({
  is_key_spend: session.is_internal_key && !session.root_hash,
  root_hash: session.root_hash,
});

/** Spend a taproot output of a MuSig2 aggregate of an LND key and a key that
  signPsbt signs with, then broadcast and confirm the spend

  The shape is how the aggregate key is used:
  - key: the internal key of an output without scripts
  - root: the internal key of an output that commits to a script
  - leaf: the key of a leaf script

  {
    generate: <Generate Blocks Function>
    lnd: <Authenticated LND API Object>
    shape: <Output Shape String>
  }

  @returns via Promise
  {
    is_confirmed: <Spend Is Confirmed Bool>
  }
*/
module.exports = async ({generate, lnd, shape}) => {
  const lndKey = await getPublicKey({lnd, family: keyFamily});

  const privateKey = randomBytes(32);

  const localKey = bufferAsHex(from(pointFromScalar(privateKey, true)));

  // LND aggregates the keys in sorted order, so participants are sorted
  const {sorted} = sortKeys({
    public_keys: [lndKey.public_key, localKey].map(hexAsBuffer),
  });

  const participantKeys = sorted.map(bufferAsHex);

  const aggregate = aggregateKeys({public_keys: sorted, tweaks: []});

  const aggregateKey = xOnlyOf(bufferAsHex(aggregate.point));

  // A key that neither signer signs with, for the other side of the output
  const otherKey = bufferAsHex(from(pointFromScalar(randomBytes(32), true)));

  // The internal key and the leaf script of each shape
  const {internalKey, script} = {
    key: {internalKey: aggregateKey},
    leaf: {internalKey: xOnlyOf(otherKey), script: pk(aggregateKey)},
    root: {internalKey: aggregateKey, script: pk(xOnlyOf(otherKey))},
  }[shape];

  const rootHash = !script ? undefined : taprootLeafHash({
    script,
    version: leafVersion,
  }).hash;

  const commitment = taprootCommitment({
    internal_key: internalKey,
    merkle_root: rootHash,
  });

  const outputScript = `5120${commitment.output_key}`;

  // Make coins for LND to fund the output with
  await generate({count: maturity});

  const {address} = encodeBech32Address({
    prefix: regtestPrefix,
    program: hexAsBuffer(commitment.output_key),
    version: 1,
  });

  // LND can still be syncing to the blocks made for it
  const sent = await waitFor(async () => {
    return await sendToChainAddress({address, lnd, tokens});
  });

  const funding = await waitFor(async () => {
    const {transactions} = await getChainTransactions({lnd});

    return transactions.find(n => n.id === sent.id);
  });

  const vout = componentsOfTransaction({transaction: funding.transaction})
    .outputs
    .findIndex(n => n.script === outputScript);

  // The spend pays back to LND, so LND can see it confirm
  const destination = await createChainAddress({lnd, format: 'p2tr'});

  const unsigned = createPsbt({
    outputs: [{
      script: outputScriptForAddress({
        address: destination.address,
        network: 'btcregtest',
      }).script,
      tokens: tokens - fee,
    }],
    utxos: [{vout, id: sent.id}],
  });

  // A control block of a single leaf has the internal key and its parity
  const controlBlock = !script ? undefined : bufferAsHex(concat([
    from([leafVersion | commitment.parity]),
    hexAsBuffer(internalKey),
  ]));

  const {psbt} = updatePsbt({
    musig2_participants: [{participant_keys: participantKeys}],
    psbt: unsigned.psbt,
    taproot_inputs: [{
      internal_key: internalKey,
      leaf_scripts: !script ? [] : [{script, control_block: controlBlock}],
      root_hash: rootHash,
      vin: 0,
    }],
    transactions: [funding.transaction],
  });

  const [session, ...more] = musig2Sessions({psbt}).sessions;

  equal(more.length, 0, 'There is one MuSig2 session to sign');
  equal(session.is_internal_key, shape !== 'leaf', 'Signs as internal key');

  // LND starts its session first, since signPsbt signs as the last signer
  const started = await beginGroupSigningSession({
    lnd,
    ...lndTweak(session),
    key_family: keyFamily,
    key_index: lndKey.index,
    public_keys: [localKey],
  });

  equal(started.external_key, session.public_key, 'LND signs for the key');

  const withNonce = updatePsbt({
    psbt,
    musig2_public_nonces: [{
      aggregate_key: session.aggregate_key,
      leaf_hash: session.leaf_hash,
      participant_key: lndKey.public_key,
      public_nonce: started.nonce,
      vin: session.vin,
    }],
  });

  // The local key signs as the last signer, with a deterministic nonce
  const signed = signPsbt({
    network: 'regtest',
    psbt: withNonce.psbt,
    signing_keys: [encodeWif({private_key: privateKey}).wif],
  });

  const [input] = decodePsbt({psbt: signed.psbt}).inputs;

  const isLocal = n => n.participant_key === localKey;

  const localNonce = input.musig2_public_nonces.find(isLocal);
  const localPartial = input.musig2_partial_signatures.find(isLocal);

  // LND signs once it has the nonce of the local key
  const {signature} = await updateGroupSigningSession({
    lnd,
    hash: session.message,
    id: started.id,
    nonces: [localNonce.public_nonce],
  });

  // LND aggregates the signature too, which has to be the same signature
  const lndSigned = await endGroupSigningSession({
    lnd,
    id: started.id,
    signatures: [localPartial.partial_signature],
  });

  const withPartials = updatePsbt({
    musig2_partial_signatures: [{
      aggregate_key: session.aggregate_key,
      leaf_hash: session.leaf_hash,
      partial_signature: signature,
      participant_key: lndKey.public_key,
      vin: session.vin,
    }],
    psbt: signed.psbt,
  });

  const finalized = finalizePsbt({psbt: withPartials.psbt});

  const {transaction} = extractTransaction({psbt: finalized.psbt});

  const [spend] = componentsOfTransaction({transaction}).inputs;

  // The signature is first on the witness stack of a key or leaf spend
  const [witnessSignature] = spend.witness;

  equal(witnessSignature, lndSigned.signature, 'LND aggregates the same sig');

  await broadcastChainTransaction({lnd, transaction});

  const {id} = idForTransaction({transaction});

  // Mine blocks until LND sees the spend confirm
  return await waitFor(async () => {
    await generate({});

    const {transactions} = await getChainTransactions({lnd});

    const confirmed = transactions.find(n => n.id === id);

    return !!confirmed && confirmed.is_confirmed ? {is_confirmed: true} : null;
  });
};
