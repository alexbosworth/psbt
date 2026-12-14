const {equal} = require('node:assert').strict;
const {randomBytes} = require('node:crypto');
const {rejects} = require('node:assert').strict;
const test = require('node:test');

const {decodeWif} = require('@alexbosworth/blockchain');
const {pointFromScalar} = require('tiny-secp256k1');

const {aggregateKeys} = require('./../../musig2');
const {aggregateNonces} = require('./../../musig2');
const {createPsbt} = require('./../../');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {generateNonce} = require('./../../musig2');
const {musig2Sessions} = require('./../../');
const {partialSign} = require('./../../musig2');
const {signPsbt} = require('./../../');
const {sortKeys} = require('./../../musig2');
const taprootTweak = require('./../../utxos/taproot_tweak');
const {taprootCommitment} = require('./../../utxos');
const {taprootLeafHash} = require('./../../utxos');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const network = 'bitcoin';
const wifs = vectors.participants.map(n => n.mainnet_wif);
const xOnlyOf = key => key.subarray(1);

// The private and public keys of the participants of the vectors
const keys = wifs.map(wif => {
  const {private_key} = decodeWif({wif, network: 'btc'});

  return {private_key, public_key: from(pointFromScalar(private_key, true))};
});

// A fake LND that holds keys by key family and index, and MuSig2 sessions
const fakeLnd = ({key_family, key_index, private_key}) => ({
  keys: new Map([[`${key_family}:${key_index}`, private_key]]),
  sessions: new Map(),
});

// beginGroupSigningSession with the arguments and results of ln-service,
// working as LND does: keys are sorted, and the nonce is made right away
const beginGroupSigningSession = async args => {
  const privateKey = args.lnd.keys.get(`${args.key_family}:${args.key_index}`);

  const publicKey = from(pointFromScalar(privateKey, true));

  const all = [bufferAsHex(publicKey), ...args.public_keys];

  // LND aggregates the keys in sorted order
  const {sorted} = sortKeys({public_keys: [...new Set(all)].map(hexAsBuffer)});

  const aggregate = aggregateKeys({public_keys: sorted, tweaks: []});

  const isTweaked = !!args.root_hash || !!args.is_key_spend;

  // LND tweaks the aggregate key as the internal key of a taproot output
  const tweaks = !isTweaked ? [] : [{
    is_xonly: true,
    tweak: taprootTweak({
      internal_key: xOnlyOf(aggregate.point),
      merkle_root: args.root_hash,
    }).tweak,
  }];

  const {point} = aggregateKeys({tweaks, public_keys: sorted});

  // LND's nonce does not commit to a message, it is made before one is known
  const nonce = generateNonce({
    private_key: privateKey,
    public_key: publicKey,
    random: randomBytes(32),
  });

  const id = bufferAsHex(randomBytes(32));

  args.lnd.sessions.set(id, {
    tweaks,
    private_key: privateKey,
    public_keys: sorted,
    public_nonce: nonce.public_nonce,
    secret_nonce: nonce.secret_nonce,
  });

  return {
    id,
    external_key: bufferAsHex(xOnlyOf(point)),
    internal_key: isTweaked ? bufferAsHex(xOnlyOf(aggregate.point)) : null,
    nonce: bufferAsHex(nonce.public_nonce),
  };
};

// updateGroupSigningSession with the arguments and results of ln-service
const updateGroupSigningSession = async ({hash, id, lnd, nonces}) => {
  const session = lnd.sessions.get(id);

  // LND only signs once with a session, so its nonce is never used twice
  if (!session || !session.secret_nonce) {
    throw [503, 'UnexpectedErrorUpdatingMuSig2Session'];
  }

  const {aggregate_nonce} = aggregateNonces({
    public_nonces: [session.public_nonce, ...nonces.map(hexAsBuffer)],
  });

  const {partial_signature} = partialSign({
    aggregate_nonce,
    message: hexAsBuffer(hash),
    private_key: session.private_key,
    public_keys: session.public_keys,
    secret_nonce: session.secret_nonce,
    tweaks: session.tweaks,
  });

  delete session.secret_nonce;

  return {signature: bufferAsHex(partial_signature)};
};

// endGroupSigningSession with the arguments of ln-service, to clean up
const endGroupSigningSession = async ({id, lnd}) => {
  lnd.sessions.delete(id);

  return {};
};

// The LND options of a session: LND takes a taproot tweak as a script root,
// or as a key spend of an output without a script tree
const lndTweak = session => ({
  is_key_spend: session.is_internal_key && !session.root_hash,
  root_hash: session.root_hash,
});

// The session of a participant key
const sessionFor = (psbt, key) => {
  return musig2Sessions({psbt}).sessions.find(n => {
    return n.participant_keys.includes(key);
  });
};

// LND starts a session and adds its nonce to the PSBT
const lndNonce = async ({lnd, psbt, signer}) => {
  const key = bufferAsHex(keys[signer].public_key);

  const session = sessionFor(psbt, key);

  const started = await beginGroupSigningSession({
    lnd,
    ...lndTweak(session),
    key_family: 0,
    key_index: signer,
    public_keys: session.participant_keys.filter(n => n !== key),
  });

  // LND has to sign for the same key as the session
  if (started.external_key !== session.public_key) {
    await endGroupSigningSession({lnd, id: started.id});

    throw new Error('ExpectedLndToSignForSessionKey');
  }

  const updated = updatePsbt({
    psbt,
    musig2_public_nonces: [{
      aggregate_key: session.aggregate_key,
      leaf_hash: session.leaf_hash,
      participant_key: key,
      public_nonce: started.nonce,
      vin: session.vin,
    }],
  });

  return {id: started.id, psbt: updated.psbt};
};

// LND signs once every other participant has a nonce
const lndSign = async ({id, lnd, psbt, signer}) => {
  const key = bufferAsHex(keys[signer].public_key);

  const session = sessionFor(psbt, key);

  const {signature} = await updateGroupSigningSession({
    id,
    lnd,
    hash: session.message,
    nonces: session.public_nonces
      .filter(n => n.participant_key !== key)
      .map(n => n.public_nonce),
  });

  await endGroupSigningSession({id, lnd});

  return updatePsbt({
    psbt,
    musig2_partial_signatures: [{
      aggregate_key: session.aggregate_key,
      leaf_hash: session.leaf_hash,
      partial_signature: signature,
      participant_key: key,
      vin: session.vin,
    }],
  });
};

// A PSBT that spends a taproot output to the participant keys in an order
const spendTo = ({internal_key, participant_keys, root_hash, scripts}) => {
  const commitment = taprootCommitment({internal_key, merkle_root: root_hash});

  const unsigned = createPsbt({
    outputs: [{script: `0014${'11'.repeat(20)}`, tokens: 90000}],
    utxos: [{id: 'aa'.repeat(32), vout: 0}],
  });

  const tokens = hexAsBuffer('a086010000000000');
  const spent = hexAsBuffer(`5120${commitment.output_key}`);

  const withUtxo = updatePsbt({
    additional_attributes: [{
      type: '01',
      value: bufferAsHex(concat([tokens, from([spent.length]), spent])),
      vin: 0,
    }],
    psbt: unsigned.psbt,
  });

  // The control block of a single leaf script tree
  const controlBlocks = (scripts || []).map(() => {
    return bufferAsHex(concat([
      from([0xc0 | commitment.parity]),
      hexAsBuffer(internal_key),
    ]));
  });

  return updatePsbt({
    musig2_participants: [{participant_keys}],
    psbt: withUtxo.psbt,
    taproot_inputs: [{
      internal_key,
      leaf_scripts: (scripts || []).map((script, i) => ({
        script,
        control_block: controlBlocks[i],
      })),
      root_hash,
      vin: 0,
    }],
  }).psbt;
};

// Two LND nodes and a signer with a WIF key sign, then it is finalized
const signWithLnd = async psbt => {
  const lnds = [0, 1].map(i => fakeLnd({
    key_family: 0,
    key_index: i,
    private_key: keys[i].private_key,
  }));

  // Each LND node adds its nonce
  const first = await lndNonce({psbt, lnd: lnds[0], signer: 0});
  const second = await lndNonce({lnd: lnds[1], psbt: first.psbt, signer: 1});

  // The last participant signs with a deterministic nonce
  const last = signPsbt({
    network,
    psbt: second.psbt,
    signing_keys: [wifs[2]],
  });

  // Each LND node signs once every nonce is known
  const firstSigned = await lndSign({
    id: first.id,
    lnd: lnds[0],
    psbt: last.psbt,
    signer: 0,
  });

  const secondSigned = await lndSign({
    id: second.id,
    lnd: lnds[1],
    psbt: firstSigned.psbt,
    signer: 1,
  });

  // LND sessions are cleaned up once they sign
  equal(lnds.every(lnd => !lnd.sessions.size), true, 'Sessions are ended');

  return finalizePsbt({psbt: secondSigned.psbt}).psbt;
};

[
  [0, 'LND signs as a participant of an aggregate output key'],
  [3, 'LND signs as a participant of an aggregate internal key'],
  [6, 'LND signs as a participant of an aggregate key in a leaf'],
].forEach(([index, msg]) => {
  return test(msg, async () => {
    const finalized = await signWithLnd(vectors.valid[index].psbt);

    const {transaction} = extractTransaction({psbt: finalized});

    equal(!!transaction, true, 'Signed transaction is extracted');

    return;
  });
});

test('LND signs as an internal key committing to a script', async () => {
  const participantKeys = keys.map(n => bufferAsHex(n.public_key));

  const aggregate = aggregateKeys({
    public_keys: participantKeys.map(hexAsBuffer),
    tweaks: [],
  });

  // A leaf that the first participant key could spend alone
  const script = `20${bufferAsHex(xOnlyOf(keys[0].public_key))}ac`;

  const {hash} = taprootLeafHash({script, version: 0xc0});

  const psbt = spendTo({
    internal_key: bufferAsHex(xOnlyOf(aggregate.point)),
    participant_keys: participantKeys,
    root_hash: hash,
    scripts: [script],
  });

  const session = sessionFor(psbt, participantKeys[0]);

  equal(session.is_internal_key, true, 'Signs as the internal key');
  equal(session.root_hash, hash, 'Taproot tweak commits to the script root');

  const {transaction} = extractTransaction({psbt: await signWithLnd(psbt)});

  equal(!!transaction, true, 'Signed transaction is extracted');

  return;
});

test('LND cannot sign for a key derived from an aggregate key', async () => {
  const psbt = vectors.valid[9].psbt;

  const session = sessionFor(psbt, bufferAsHex(keys[0].public_key));

  // The derivation steps are plain tweaks, which LND is not given
  equal(session.tweaks.filter(n => !n.is_xonly).length, 2, 'Plain tweaks');

  const lnd = fakeLnd({key_family: 0, key_index: 0, ...keys[0]});

  await rejects(
    lndNonce({lnd, psbt, signer: 0}),
    new Error('ExpectedLndToSignForSessionKey'),
    'LND signs for another key without the derivation tweaks'
  );

  equal(lnd.sessions.size, 0, 'The LND session is ended');

  return;
});

test('LND cannot sign for participants out of sorted order', async () => {
  const unsorted = [keys[1], keys[0], keys[2]].map(n => {
    return bufferAsHex(n.public_key);
  });

  const aggregate = aggregateKeys({
    public_keys: unsorted.map(hexAsBuffer),
    tweaks: [],
  });

  const psbt = spendTo({
    internal_key: bufferAsHex(xOnlyOf(aggregate.point)),
    participant_keys: unsorted,
  });

  const lnd = fakeLnd({key_family: 0, key_index: 0, ...keys[0]});

  await rejects(
    lndNonce({lnd, psbt, signer: 0}),
    new Error('ExpectedLndToSignForSessionKey'),
    'LND sorts the keys, so it aggregates another key'
  );

  return;
});

test('LND does not sign twice with a session', async () => {
  const lnd = fakeLnd({key_family: 0, key_index: 0, ...keys[0]});

  const {id} = await lndNonce({lnd, psbt: vectors.valid[0].psbt, signer: 0});

  const sign = () => updateGroupSigningSession({
    id,
    lnd,
    hash: '00'.repeat(32),
    nonces: [
      bufferAsHex(generateNonce({
        public_key: keys[1].public_key,
        random: randomBytes(32),
      }).public_nonce),
    ],
  });

  await sign();

  await rejects(sign, err => {
    equal(err[1], 'UnexpectedErrorUpdatingMuSig2Session', 'Signed once');

    return true;
  });

  return;
});
