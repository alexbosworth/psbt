// Independent spec reference code for BIP tests, written from the BIP texts
// and kept apart from the library so that tests check against the specs

const {createHash} = require('node:crypto');
const {createHmac} = require('node:crypto');
const {randomBytes} = require('node:crypto');

const ecc = require('tiny-secp256k1');

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const {alloc} = Buffer;
const {concat} = Buffer;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');
const n = BigInt(
  '0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141'
);

const asBig = buffer => BigInt(`0x${buffer.toString('hex') || '0'}`);
const asBytes = i => hexAsBuffer(i.toString(16).padStart(64, '0'));
const mod = a => ((a % n) + n) % n;
const sha256 = data => createHash('sha256').update(data).digest();
const hash256 = data => sha256(sha256(data));
const ripemd160 = data => createHash('ripemd160').update(data).digest();
const hash160 = data => ripemd160(sha256(data));
const hasEvenY = point => point[0] === 2;
const xOnly = point => point.subarray(1);
const liftX = x => concat([from([2]), x]);
const asBuffer = data => data === null ? null : from(data);
const G = asBuffer(ecc.pointFromScalar(asBytes(1n), true));

// BIP 340 tagged hash
const taggedHash = (tag, data) => {
  const tagHash = sha256(from(tag, 'utf8'));

  return sha256(concat([tagHash, tagHash, data]));
};

// Point arithmetic where null is the point at infinity
const addPoints = (a, b) => {
  if (a === null) {
    return b;
  }

  if (b === null) {
    return a;
  }

  return asBuffer(ecc.pointAdd(a, b, true));
};

const mulPoint = (point, k) => {
  if (mod(k) === 0n) {
    return null;
  }

  return asBuffer(ecc.pointMultiply(point, asBytes(mod(k)), true));
};

const negatePoint = p => concat([from([p[0] === 2 ? 3 : 2]), p.subarray(1)]);

// Bitcoin compact size
const compactSize = number => {
  if (number < 0xfd) {
    return from([number]);
  }

  const buffer = alloc(3);

  buffer[0] = 0xfd;
  buffer.writeUInt16LE(number, 1);

  return buffer;
};

const uint32 = number => {
  const buffer = alloc(4);

  buffer.writeUInt32LE(number);

  return buffer;
};

const uint64 = number => {
  const buffer = alloc(8);

  buffer.writeBigUInt64LE(BigInt(number));

  return buffer;
};

const withLength = buffer => concat([compactSize(buffer.length), buffer]);

// BIP 327 KeySort
const keySort = keys => keys.slice().sort((a, b) => from(a, 'hex').compare(
  from(b, 'hex')
));

// BIP 327 KeyAgg with tweaks applied in order (ApplyTweak)
const keyAgg = (keys, tweaks = []) => {
  const pks = keys.map(k => hexAsBuffer(k));
  const list = taggedHash('KeyAgg list', concat(pks));
  const second = pks.find(pk => !pk.equals(pks[0]));

  const coefficient = pk => {
    if (!!second && pk.equals(second)) {
      return 1n;
    }

    return mod(asBig(taggedHash('KeyAgg coefficient', concat([list, pk]))));
  };

  let q = null;

  pks.forEach(pk => q = addPoints(q, mulPoint(pk, coefficient(pk))));

  let gacc = 1n;
  let tacc = 0n;

  tweaks.forEach(({tweak, is_xonly}) => {
    const g = is_xonly && !hasEvenY(q) ? n - 1n : 1n;
    const t = asBig(hexAsBuffer(tweak));

    q = addPoints(mulPoint(q, g), mulPoint(G, t));
    gacc = mod(g * gacc);
    tacc = mod(t + g * tacc);
  });

  return {coefficient, gacc, point: q, tacc};
};

// BIP 327 NonceGen, with fresh randomness
const nonceGen = () => {
  const k1 = mod(asBig(randomBytes(32))) || 1n;
  const k2 = mod(asBig(randomBytes(32))) || 1n;

  return {
    k1,
    k2,
    public_nonce: concat([mulPoint(G, k1), mulPoint(G, k2)]).toString('hex'),
  };
};

// BIP 327 NonceAgg
const nonceAgg = nonces => {
  const parts = nonces.map(n => hexAsBuffer(n));

  const r1 = parts.reduce((s, p) => addPoints(s, p.subarray(0, 33)), null);
  const r2 = parts.reduce((s, p) => addPoints(s, p.subarray(33, 66)), null);

  const bytesOf = p => p === null ? alloc(33) : p;

  return {r1, r2, bytes: concat([bytesOf(r1), bytesOf(r2)])};
};

// BIP 327 session values
const sessionValues = ({keys, message, nonces, tweaks}) => {
  const agg = keyAgg(keys, tweaks);
  const aggNonce = nonceAgg(nonces);
  const msg = hexAsBuffer(message);

  const b = mod(asBig(taggedHash(
    'MuSig/noncecoef',
    concat([aggNonce.bytes, xOnly(agg.point), msg])
  )));

  const r2b = aggNonce.r2 === null ? null : mulPoint(aggNonce.r2, b);
  const rPrime = addPoints(aggNonce.r1, r2b);
  const r = rPrime === null ? G : rPrime;

  const e = mod(asBig(taggedHash(
    'BIP0340/challenge',
    concat([xOnly(r), xOnly(agg.point), msg])
  )));

  return {agg, b, e, r};
};

// BIP 327 Sign
const sign = ({keys, message, nonces, private_key, secret, tweaks}) => {
  const {agg, b, e, r} = sessionValues({keys, message, nonces, tweaks});
  const d = asBig(hexAsBuffer(private_key));
  const pk = asBuffer(ecc.pointFromScalar(asBytes(d), true));

  const k1 = hasEvenY(r) ? secret.k1 : n - secret.k1;
  const k2 = hasEvenY(r) ? secret.k2 : n - secret.k2;
  const g = hasEvenY(agg.point) ? 1n : n - 1n;
  const a = agg.coefficient(pk);

  const s = mod(k1 + b * k2 + e * a * mod(g * agg.gacc * d));

  return asBytes(s).toString('hex');
};

// BIP 327 PartialSigVerify
const partialSigVerify = args => {
  const {agg, b, e, r} = sessionValues(args);
  const s = asBig(hexAsBuffer(args.partial_signature));

  if (s >= n) {
    return false;
  }

  const nonce = hexAsBuffer(args.public_nonce);
  const pk = hexAsBuffer(args.participant_key);

  let re = addPoints(nonce.subarray(0, 33), mulPoint(nonce.subarray(33), b));

  re = hasEvenY(r) ? re : negatePoint(re);

  const g = mod((hasEvenY(agg.point) ? 1n : n - 1n) * agg.gacc);
  const a = agg.coefficient(pk);
  const expected = addPoints(re, mulPoint(pk, mod(e * a * g)));

  return !!expected && mulPoint(G, s).equals(expected);
};

// BIP 327 PartialSigAgg
const partialSigAgg = ({keys, message, nonces, signatures, tweaks}) => {
  const {agg, e, r} = sessionValues({keys, message, nonces, tweaks});
  const g = hasEvenY(agg.point) ? 1n : n - 1n;

  const s = signatures.reduce((sum, sig) => {
    return mod(sum + asBig(hexAsBuffer(sig)));
  }, mod(e * g * agg.tacc));

  return concat([xOnly(r), asBytes(s)]).toString('hex');
};

// BIP 32 CKDpub for unhardened children, giving the I_L tweak of each step
const derive = ({chain_code, path, public_key}) => {
  let chain = hexAsBuffer(chain_code);
  let key = hexAsBuffer(public_key);
  const tweaks = [];

  path.forEach(index => {
    const i = createHmac('sha512', chain)
      .update(concat([key, uint32(index).reverse()]))
      .digest();

    tweaks.push(i.subarray(0, 32).toString('hex'));
    key = asBuffer(ecc.pointAddScalar(key, i.subarray(0, 32), true));
    chain = i.subarray(32);
  });

  return {chain_code: chain.toString('hex'), key: key.toString('hex'), tweaks};
};

// BIP 328 chain code for synthetic xpubs of aggregate keys
const musig2ChainCode =
  '868087ca02a6f974c4598924c36b57762d32cb45717167e300622c7167e38965';

// BIP 32 fingerprint of a compressed public key
const fingerprint = key => hash160(hexAsBuffer(key)).subarray(0, 4)
  .toString('hex');

// BIP 32 serialization of an xpub
const xpub = ({chain_code, depth, fingerprint, index, key, version}) => {
  const data = concat([
    hexAsBuffer(version || '0488b21e'),
    from([depth || 0]),
    hexAsBuffer(fingerprint || '00000000'),
    uint32(index || 0).reverse(),
    hexAsBuffer(chain_code),
    hexAsBuffer(key),
  ]);

  return data;
};

const base58Check = data => {
  const full = concat([data, hash256(data).subarray(0, 4)]);
  let number = asBig(full);
  let encoded = '';

  while (number > 0n) {
    encoded = alphabet[Number(number % 58n)] + encoded;
    number /= 58n;
  }

  for (const byte of full) {
    if (byte !== 0) {
      break;
    }

    encoded = `1${encoded}`;
  }

  return encoded;
};

// Regtest WIF for a compressed key
const wif = key => base58Check(concat([
  from([0xef]),
  hexAsBuffer(key),
  from([1]),
]));

// Private key and compressed public key from a seed number
const keyPair = seed => {
  const privateKey = asBytes(mod(asBig(sha256(from(`key:${seed}`)))));

  return {
    private_key: privateKey.toString('hex'),
    public_key: from(ecc.pointFromScalar(privateKey, true)).toString('hex'),
    wif: wif(privateKey.toString('hex')),
  };
};

// BIP 341 tap leaf hash
const tapLeafHash = (script, version = 0xc0) => taggedHash(
  'TapLeaf',
  concat([from([version]), withLength(hexAsBuffer(script))])
).toString('hex');

// BIP 341 tap branch hash
const tapBranch = (a, b) => {
  const [x, y] = [hexAsBuffer(a), hexAsBuffer(b)].sort((p, q) => p.compare(q));

  return taggedHash('TapBranch', concat([x, y])).toString('hex');
};

// BIP 341 taproot tweak and output key
const taprootOutput = ({internal_key, root}) => {
  const data = concat([
    hexAsBuffer(internal_key),
    !!root ? hexAsBuffer(root) : alloc(0),
  ]);

  const tweak = taggedHash('TapTweak', data);
  const q = asBuffer(
    ecc.pointAddScalar(liftX(hexAsBuffer(internal_key)), tweak, true)
  );

  return {
    output_key: xOnly(q).toString('hex'),
    parity: hasEvenY(q) ? 0 : 1,
    script: `5120${xOnly(q).toString('hex')}`,
    tweak: tweak.toString('hex'),
  };
};

// BIP 341 control block
const controlBlock = ({internal_key, parity, path}) => concat([
  from([0xc0 | parity]),
  hexAsBuffer(internal_key),
  ...(path || []).map(hexAsBuffer),
]).toString('hex');

// Serialize a transaction without witnesses
const serializeTx = ({inputs, locktime, outputs, version}) => concat([
  uint32(version || 2),
  compactSize(inputs.length),
  ...inputs.map(input => concat([
    hexAsBuffer(input.id).reverse(),
    uint32(input.vout),
    withLength(hexAsBuffer(input.script || '')),
    uint32(input.sequence === undefined ? 0xffffffff : input.sequence),
  ])),
  compactSize(outputs.length),
  ...outputs.map(output => concat([
    uint64(output.value),
    withLength(hexAsBuffer(output.script)),
  ])),
  uint32(locktime || 0),
]).toString('hex');

const txId = hex => hash256(hexAsBuffer(hex)).reverse().toString('hex');

// Parse a transaction, with or without witnesses
const parseTx = hex => {
  const data = hexAsBuffer(hex);
  let offset = 0;

  const read = size => {
    offset += size;

    return data.subarray(offset - size, offset);
  };

  const readSize = () => {
    const first = read(1)[0];

    if (first < 0xfd) {
      return first;
    }

    if (first === 0xfd) {
      return read(2).readUInt16LE();
    }

    return read(4).readUInt32LE();
  };

  const version = read(4).readUInt32LE();
  const isWitness = data[offset] === 0 && data[offset + 1] === 1;

  if (isWitness) {
    read(2);
  }

  const inputs = [...Array(readSize())].map(() => ({
    id: from(read(32)).reverse().toString('hex'),
    vout: read(4).readUInt32LE(),
    script: read(readSize()).toString('hex'),
    sequence: read(4).readUInt32LE(),
  }));

  const outputs = [...Array(readSize())].map(() => ({
    value: Number(read(8).readBigUInt64LE()),
    script: read(readSize()).toString('hex'),
  }));

  const witnesses = inputs.map(() => {
    if (!isWitness) {
      return [];
    }

    return [...Array(readSize())].map(() => read(readSize()).toString('hex'));
  });

  const locktime = read(4).readUInt32LE();

  return {inputs, locktime, outputs, version, witnesses};
};

// BIP 341 signature message hash, with no annex
const sigHash = ({hash_type, leaf_hash, prevouts, transaction, vin}) => {
  const tx = parseTx(transaction);
  const outputType = hash_type === 0 ? 1 : hash_type & 3;
  const isAnyoneCanPay = !!(hash_type & 0x80);

  const outpoint = input => concat([
    hexAsBuffer(input.id).reverse(),
    uint32(input.vout),
  ]);

  const output = out => concat([
    uint64(out.value),
    withLength(hexAsBuffer(out.script)),
  ]);

  const parts = [from([0]), from([hash_type])];

  parts.push(uint32(tx.version), uint32(tx.locktime));

  if (!isAnyoneCanPay) {
    parts.push(
      sha256(concat(tx.inputs.map(outpoint))),
      sha256(concat(prevouts.map(n => uint64(n.value)))),
      sha256(concat(prevouts.map(n => withLength(hexAsBuffer(n.script))))),
      sha256(concat(tx.inputs.map(n => uint32(n.sequence))))
    );
  }

  if (outputType !== 2 && outputType !== 3) {
    parts.push(sha256(concat(tx.outputs.map(output))));
  }

  parts.push(from([!!leaf_hash ? 2 : 0]));

  if (isAnyoneCanPay) {
    parts.push(
      outpoint(tx.inputs[vin]),
      uint64(prevouts[vin].value),
      withLength(hexAsBuffer(prevouts[vin].script)),
      uint32(tx.inputs[vin].sequence)
    );
  } else {
    parts.push(uint32(vin));
  }

  if (outputType === 3) {
    parts.push(sha256(output(tx.outputs[vin])));
  }

  if (!!leaf_hash) {
    parts.push(hexAsBuffer(leaf_hash), from([0]), uint32(0xffffffff));
  }

  return taggedHash('TapSighash', concat(parts)).toString('hex');
};

// BIP 340 verification
const verifySchnorr = ({message, public_key, signature}) => ecc.verifySchnorr(
  hexAsBuffer(message),
  hexAsBuffer(public_key),
  hexAsBuffer(signature)
);

// Base58Check decoding
const base58Decode = text => {
  let number = 0n;

  for (const char of text) {
    number = number * 58n + BigInt(alphabet.indexOf(char));
  }

  const data = hexAsBuffer(number.toString(16).padStart(164, '0'))
    .subarray(-82);

  return data.subarray(0, data.length - 4);
};

// The key and chain code of a BIP 32 xpub
const parseXpub = text => {
  const data = base58Decode(text);

  return {
    chain_code: data.subarray(13, 45).toString('hex'),
    key: data.subarray(45, 78).toString('hex'),
  };
};

module.exports = {
  compactSize,
  parseXpub,
  controlBlock,
  derive,
  fingerprint,
  hash160,
  keyAgg,
  keyPair,
  keySort,
  musig2ChainCode,
  n,
  nonceAgg,
  nonceGen,
  parseTx,
  partialSigAgg,
  partialSigVerify,
  serializeTx,
  sigHash,
  sign,
  tapBranch,
  tapLeafHash,
  taprootOutput,
  txId,
  verifySchnorr,
  xpub,
  base58Check,
};
