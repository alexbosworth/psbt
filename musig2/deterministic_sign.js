const {isPrivate} = require('tiny-secp256k1');
const {pointFromScalar} = require('tiny-secp256k1');

const {aggregateNonceByteLength} = require('./constants');
const aggregateKeys = require('./aggregate_keys');
const aggregateNonces = require('./aggregate_nonces');
const partialSign = require('./partial_sign');
const {scalarByteLength} = require('./constants');
const hashAsScalar = require('./hash_as_scalar');
const taggedHash = require('./tagged_hash');

const {alloc} = Buffer;
const {concat} = Buffer;
const {from} = Buffer;
const {isBuffer} = Buffer;
const wipe = bytes => bytes.fill(0);
const xor = (a, b) => from(a.map((byte, i) => byte ^ b[i]));

/** Make a MuSig2 nonce and partial signature, as BIP 327 DeterministicSign

  {
    aggregate_other_nonce: <Aggregate Nonce of Other Signers Buffer Object>
    message: <Message Buffer Object>
    private_key: <Private Key Buffer Object>
    public_keys: [<Compressed Public Key Buffer Object>]
    [random]: <Random 32 Bytes Buffer Object>
    tweaks: [{
      is_xonly: <Tweak Is X Only Bool>
      tweak: <Tweak Buffer Object>
    }]
  }

  @throws
  <ExpectedValidMusig2AggregateOtherNonce Error>
  <ExpectedValidMusig2PrivateKey Error>
  <ExpectedValidRandomBytesForMusig2DeterministicSign Error>
  <UnexpectedZeroMusig2SecretNonce Error>
  <Aggregate Keys Error>
  <Partial Sign Error>

  @returns
  {
    partial_signature: <Partial Signature Buffer Object>
    public_nonce: <Public Nonce Buffer Object>
  }
*/
module.exports = args => {
  const key = args.private_key;
  const random = args.random;

  if (!!random && (!isBuffer(random) || random.length !== scalarByteLength)) {
    throw new Error('ExpectedValidRandomBytesForMusig2DeterministicSign');
  }

  if (!isBuffer(key) || key.length !== scalarByteLength) {
    throw new Error('ExpectedValidMusig2PrivateKey');
  }

  const aux = !!random ? taggedHash({data: random, tag: 'MuSig/aux'}) : null;

  // Random bytes are mixed into the private key when they are given
  const secret = !!aux ? xor(key, aux.hash) : key;

  const {point} = aggregateKeys({
    public_keys: args.public_keys,
    tweaks: args.tweaks,
  });

  const otherNonce = args.aggregate_other_nonce;

  const isNonce = isBuffer(otherNonce) &&
    otherNonce.length === aggregateNonceByteLength;

  if (!isNonce) {
    throw new Error('ExpectedValidMusig2AggregateOtherNonce');
  }

  const messageLength = alloc(8);

  messageLength.writeBigUInt64BE(BigInt(args.message.length));

  // The nonce is derived from the other nonces, so this signer is last
  const [k1, k2] = [0, 1].map(i => {
    const data = concat([
      secret,
      otherNonce,
      point.subarray(1),
      messageLength,
      args.message,
      from([i]),
    ]);

    const {hash} = taggedHash({data, tag: 'MuSig/deterministic/nonce'});

    const {scalar} = hashAsScalar({hash});

    // The hashed data has the secret, and a hash can be reduced
    wipe(data);

    if (scalar !== hash) {
      wipe(hash);
    }

    return scalar;
  });

  // The mixed secret is wiped, the private key is the caller's
  if (!!aux) {
    wipe(aux.hash);
    wipe(secret);
  }

  const scalars = [k1, k2].filter(n => !!n);

  // A zero scalar only happens with negligible probability
  if (scalars.length !== 2) {
    scalars.forEach(wipe);

    throw new Error('UnexpectedZeroMusig2SecretNonce');
  }

  if (!isPrivate(key)) {
    scalars.forEach(wipe);

    throw new Error('ExpectedValidMusig2PrivateKey');
  }

  const publicNonce = concat(scalars.map(k => pointFromScalar(k, true)));

  const secretNonce = concat([...scalars, pointFromScalar(key, true)]);

  scalars.forEach(wipe);

  try {
    let aggregateNonce;

    // The nonce of the other signers has to aggregate with this nonce
    try {
      aggregateNonce = aggregateNonces({
        public_nonces: [publicNonce, otherNonce],
      }).aggregate_nonce;
    } catch (err) {
      throw new Error('ExpectedValidMusig2AggregateOtherNonce');
    }

    const {partial_signature} = partialSign({
      aggregate_nonce: aggregateNonce,
      message: args.message,
      private_key: key,
      public_keys: args.public_keys,
      secret_nonce: secretNonce,
      tweaks: args.tweaks,
    });

    return {partial_signature, public_nonce: publicNonce};
  } finally {
    // The secret nonce is wiped whether or not it signs
    wipe(secretNonce);
  }
};
