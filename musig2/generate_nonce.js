const {pointFromScalar} = require('tiny-secp256k1');

const {compressedPointByteLength} = require('./constants');
const {scalarByteLength} = require('./constants');
const hashAsScalar = require('./hash_as_scalar');
const taggedHash = require('./tagged_hash');
const {xOnlyKeyByteLength} = require('./constants');

const {alloc} = Buffer;
const {concat} = Buffer;
const {from} = Buffer;
const hasMessage = 1;
const {isBuffer} = Buffer;
const noMessage = from([0]);
const wipe = bytes => bytes.fill(0);
const xor = (a, b) => from(a.map((byte, i) => byte ^ b[i]));

// Lengths are encoded as big endian numbers of a fixed number of bytes
const lengthOf = (data, bytes) => {
  const length = alloc(8);

  length.writeBigUInt64BE(BigInt(data.length));

  return length.subarray(8 - bytes);
};

/** Generate a MuSig2 nonce, as BIP 327 NonceGen does

  {
    [aggregate_key]: <Aggregate X Only Public Key Buffer Object>
    [extra]: <Extra Input Buffer Object>
    [message]: <Message Buffer Object>
    [private_key]: <Private Key Buffer Object>
    public_key: <Compressed Public Key Buffer Object>
    random: <Fresh Random 32 Bytes Buffer Object>
  }

  @throws
  <ExpectedCompressedPublicKeyToGenerateMusig2Nonce Error>
  <ExpectedRandomBytesToGenerateMusig2Nonce Error>
  <ExpectedValidAggregateKeyToGenerateMusig2Nonce Error>
  <ExpectedValidPrivateKeyToGenerateMusig2Nonce Error>
  <UnexpectedZeroMusig2SecretNonce Error>

  @returns
  {
    public_nonce: <Public Nonce Buffer Object>
    secret_nonce: <Secret Nonce Buffer Object>
  }
*/
module.exports = args => {
  const aggregateKey = args.aggregate_key || alloc(0);
  const extra = args.extra || alloc(0);

  if (!isBuffer(args.random) || args.random.length !== scalarByteLength) {
    throw new Error('ExpectedRandomBytesToGenerateMusig2Nonce');
  }

  const isKey = isBuffer(args.public_key);

  if (!isKey || args.public_key.length !== compressedPointByteLength) {
    throw new Error('ExpectedCompressedPublicKeyToGenerateMusig2Nonce');
  }

  const key = args.private_key;

  if (!!key && (!isBuffer(key) || key.length !== scalarByteLength)) {
    throw new Error('ExpectedValidPrivateKeyToGenerateMusig2Nonce');
  }

  if (aggregateKey.length && aggregateKey.length !== xOnlyKeyByteLength) {
    throw new Error('ExpectedValidAggregateKeyToGenerateMusig2Nonce');
  }

  const aux = taggedHash({data: args.random, tag: 'MuSig/aux'});

  // The private key is mixed into the random bytes when it is known
  const random = !!key ? xor(key, aux.hash) : args.random;

  // A missing message is different from an empty message
  const message = !args.message ? noMessage : concat([
    from([hasMessage]),
    lengthOf(args.message, 8),
    args.message,
  ]);

  const [k1, k2] = [0, 1].map(i => {
    const data = concat([
      random,
      lengthOf(args.public_key, 1),
      args.public_key,
      lengthOf(aggregateKey, 1),
      aggregateKey,
      message,
      lengthOf(extra, 4),
      extra,
      from([i]),
    ]);

    const {hash} = taggedHash({data, tag: 'MuSig/nonce'});

    const {scalar} = hashAsScalar({hash});

    // The hashed data has the random bytes, and a hash can be reduced
    wipe(data);

    if (scalar !== hash) {
      wipe(hash);
    }

    return scalar;
  });

  // The mixed random bytes are wiped, the given ones are the caller's
  wipe(aux.hash);

  if (random !== args.random) {
    wipe(random);
  }

  // A zero scalar only happens with negligible probability
  if (!k1 || !k2) {
    [k1, k2].filter(n => !!n).forEach(wipe);

    throw new Error('UnexpectedZeroMusig2SecretNonce');
  }

  const scalars = [k1, k2];

  // The public nonce is the two secret scalars as points
  const points = scalars.map(scalar => pointFromScalar(scalar, true));

  const secretNonce = concat([...scalars, args.public_key]);

  scalars.forEach(wipe);

  // The secret nonce has to stay secret and sign only once
  return {public_nonce: concat(points), secret_nonce: secretNonce};
};
