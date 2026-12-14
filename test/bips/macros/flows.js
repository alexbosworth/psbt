// Shared steps for BIP tests: making funded PSBTs, MuSig2 rounds made with
// the reference code, and checks of final signatures against the BIP texts

const {createPsbt} = require('./../../../');
const {decodePsbt} = require('./../../../');
const {extractTransaction} = require('./../../../');
const {updatePsbt} = require('./../../../');

const ref = require('./reference');

const changeScript = `0014${'11'.repeat(20)}`;
const fee = 1000;
const {from} = Buffer;
const hexAsBuffer = hex => from(hex, 'hex');

// Compressed key of a taproot output key from its parity
const compressedOutputKey = ({output_key, parity}) => {
  return `${parity ? '03' : '02'}${output_key}`;
};

// A PSBT spending taproot outputs, with the witness UTXO of each input
const fundedPsbt = ({outputs, spends}) => {
  const funding = ref.serializeTx({
    inputs: [{id: 'ab'.repeat(32), vout: 0}],
    outputs: spends,
  });

  const id = ref.txId(funding);
  const total = spends.reduce((sum, n) => sum + n.value, 0);

  const paying = outputs || [{script: changeScript, value: total - fee}];

  const {psbt} = createPsbt({
    outputs: paying.map(n => ({script: n.script, tokens: n.value})),
    utxos: spends.map((n, vout) => ({id, vout})),
  });

  return {
    prevouts: spends,
    psbt: updatePsbt({psbt, transactions: [funding]}).psbt,
  };
};

// The input of a PSBT
const inputOf = (psbt, vin = 0) => decodePsbt({psbt}).inputs[vin];

// The final witness of each input, from the extracted transaction
const finalWitnesses = psbt => {
  const {transaction} = extractTransaction({psbt});

  return ref.parseTx(transaction).witnesses;
};

// Check a BIP 340 signature against a public key and the BIP 341 message
const isValidSignature = args => {
  const signature = args.signature;
  const isDefault = signature.length === 128;
  const hashType = isDefault ? 0 : parseInt(signature.slice(128), 16);

  // A 65 byte signature with a hash type of zero is invalid (BIP 341)
  if (!isDefault && hashType === 0) {
    return false;
  }

  const message = ref.sigHash({
    hash_type: hashType,
    leaf_hash: args.leaf_hash,
    prevouts: args.prevouts,
    transaction: decodePsbt({psbt: args.psbt}).unsigned_transaction,
    vin: args.vin || 0,
  });

  return ref.verifySchnorr({
    message,
    public_key: args.public_key,
    signature: signature.slice(0, 128),
  });
};

// A MuSig2 round made with the reference code by participants that use
// other software: nonces first, then partial signatures
const externalNonces = ({aggregate_key, leaf_hash, signers, vin}) => {
  return signers.map(signer => {
    const nonce = ref.nonceGen();

    return {
      secret: nonce,
      signer,
      update: {
        aggregate_key,
        leaf_hash,
        participant_key: signer.public_key,
        public_nonce: nonce.public_nonce,
        vin: vin || 0,
      },
    };
  });
};

// Partial signatures of participants using other software (BIP 327 Sign)
const externalPartials = args => {
  const nonces = args.nonces.map(n => n.public_nonce);

  return args.rounds.map(round => ({
    aggregate_key: args.aggregate_key,
    leaf_hash: args.leaf_hash,
    participant_key: round.signer.public_key,
    partial_signature: ref.sign({
      nonces,
      keys: args.keys,
      message: args.message,
      private_key: round.signer.private_key,
      secret: round.secret,
      tweaks: args.tweaks,
    }),
    vin: args.vin || 0,
  }));
};

// Add a raw key value pair to the start of an input or output map, as other
// software could, without any of the checks of an update
const withRawPair = ({psbt, type, value, vin, vout}) => {
  const data = hexAsBuffer(psbt);
  const inputsCount = ref.parseTx(decodePsbt({psbt}).unsigned_transaction)
    .inputs.length;

  const skip = vout === undefined ? 1 + (vin || 0) : 1 + inputsCount + vout;
  let offset = 5;
  let maps = 0;

  const readSize = () => {
    const first = data[offset];

    offset += 1;

    if (first < 0xfd) {
      return first;
    }

    offset += 2;

    return data.readUInt16LE(offset - 2);
  };

  // Skip the maps before the map that gets the pair
  while (maps < skip) {
    const keySize = readSize();

    if (!keySize) {
      maps += 1;
      continue;
    }

    offset += keySize;

    const valueSize = readSize();

    offset += valueSize;
  }

  const pair = Buffer.concat([
    ref.compactSize(type.length / 2),
    hexAsBuffer(type),
    ref.compactSize(value.length / 2),
    hexAsBuffer(value),
  ]);

  return Buffer.concat([data.subarray(0, offset), pair, data.subarray(offset)])
    .toString('hex');
};

module.exports = {
  changeScript,
  compressedOutputKey,
  externalNonces,
  externalPartials,
  fee,
  finalWitnesses,
  fundedPsbt,
  inputOf,
  isValidSignature,
  withRawPair,
};
