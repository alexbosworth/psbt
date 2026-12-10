const {checkInputSighashTypes} = require('./../checks');
const decodePsbt = require('./decode_psbt');
const encodePsbt = require('./encode_psbt');
const {hash160} = require('./../spends');
const {isValidInputSignature} = require('./../spends');
const {legacyTransactionComponents} = require('./../transactions');
const psbtSections = require('./psbt_sections');
const {spentOutputs} = require('./../spends');
const {taprootSharedHashes} = require('./../sighash');
const {taprootSighashType} = require('./../signatures');
const {transactionParts} = require('./../sighash');
const types = require('./types');
const {witnessSharedHashes} = require('./../sighash');

const bufferAsHex = buffer => buffer.toString('hex');
const {compare} = Buffer;
const globalSectionsCount = 1;
const {isArray} = Array;
const notFound = -1;
const separated = n => n.flatMap(({pairs}) => [...pairs, {separator: true}]);
const signatureTypes = [
  types.input.partial_sig,
  types.input.tap_key_sig,
  types.input.tap_script_sig,
];
const typeOfKey = key => key.subarray(0, 1).toString('hex');

// The sighash type that a partial or a taproot signature signs with
const sigHashOf = (type, signature) => {
  // A partial signature ends with its sighash type
  if (typeOfKey(type) === types.input.partial_sig) {
    return signature.at(-1);
  }

  return taprootSighashType({signature}).hash_type;
};

/** Combine multiple PSBTs

  Values that describe a spend, such as UTXOs, scripts, key origins, MuSig2
  participants, and sighash types, must match across PSBTs. For other values
  that differ, such as final scripts, MuSig2 public nonces and MuSig2
  partial signatures, the earliest PSBT's value is used.

  Signatures that differ for a key are checked against the transaction and
  the output that their input spends. When the input has a sighash type,
  only signatures of that sighash type are considered, if there are any.
  The earliest valid signature is used, or the earliest signature when none
  of them can be checked and found valid.

  Signatures must use the sighash type of their input when it has one. A 64
  byte taproot signature uses the default sighash type.

  {
    psbts: [<BIP 174 Encoded PSBT Hex String>]
  }

  @throws
  <Combine PSBT Error>

  @returns
  {
    psbt: <BIP 174 Encoded PSBT Hex String>
  }
*/
module.exports = ({psbts}) => {
  if (!isArray(psbts) || !psbts.length) {
    throw new Error('ExpectedPsbtsToCombine');
  }

  let kinds;
  const pairs = [];
  let sections;
  let transaction;

  // Decode and combine one PSBT at a time so a mismatch stops early
  psbts.forEach(psbt => {
    const decoded = decodePsbt({psbt});

    // Transactions must be unique for all combined psbts
    if (!!transaction && transaction !== decoded.unsigned_transaction) {
      throw new Error('ExpectedUniqueTransaction');
    }

    const {sections: next} = psbtSections({psbt});

    transaction = decoded.unsigned_transaction;

    // The kind of each section, the global section then inputs then outputs
    kinds = kinds || [
      'global',
      ...decoded.inputs.map(() => 'input'),
      ...decoded.outputs.map(() => 'output'),
    ];

    // Each section keeps one lookup table of its keys for the combination
    sections = sections || next.map(() => {
      return {pairs: [], signatures: new Map(), values: new Map()};
    });

    return next.forEach((section, i) => {
      const combined = sections[i];
      const mustMatch = types.must_match[kinds[i]];

      return section.forEach(pair => {
        const key = bufferAsHex(pair.type);

        // A key that is new to the section is added
        if (!combined.values.has(key)) {
          combined.values.set(key, pair.value);

          return combined.pairs.push(pair);
        }

        const isSame = combined.values.get(key).equals(pair.value);

        // Values describing the spend must match, others keep the earliest
        if (!isSame && mustMatch.includes(typeOfKey(pair.type))) {
          throw new Error('ExpectedMatchingValuesToCombinePsbts');
        }

        const isInput = kinds[i] === 'input';
        const isSignature = signatureTypes.includes(typeOfKey(pair.type));

        // Exit early when the value is not another signature of an input
        if (isSame || !isInput || !isSignature) {
          return;
        }

        const signatures = combined.signatures.get(key) || [];

        // Signatures that differ for a key are checked after combining
        return combined.signatures.set(key, [...signatures, pair.value]);
      });
    });
  });

  // Signatures that differ for a key are checked to keep a valid signature
  if (!!sections.find(n => !!n.signatures.size)) {
    const {psbt} = encodePsbt({pairs: separated(sections)});

    const combined = decodePsbt({psbt});
    const tx = legacyTransactionComponents({transaction});

    const parts = transactionParts({transaction: tx});
    const {spent} = spentOutputs({inputs: combined.inputs, transaction: tx});

    const hashes = witnessSharedHashes({parts});
    const taprootHashes = taprootSharedHashes({parts, spent});

    sections.forEach((section, i) => {
      const vin = i - globalSectionsCount;

      section.pairs = section.pairs.map(pair => {
        const others = section.signatures.get(bufferAsHex(pair.type));

        // Exit early when there is only one signature for the key
        if (!others) {
          return pair;
        }

        const input = combined.inputs[vin];
        const values = [pair.value, ...others];

        const matching = values.filter(value => {
          return sigHashOf(pair.type, value) === input.sighash_type;
        });

        // An input sighash type rules out signatures of other sighash types
        const isTyped = input.sighash_type !== undefined && !!matching.length;

        const candidates = isTyped ? matching : values;

        // The earliest valid signature is kept, or else the earliest one
        const kept = candidates.find(value => {
          return isValidInputSignature({
            hashes,
            input,
            parts,
            value,
            vin,
            spent: spent[vin],
            taproot_hashes: taprootHashes,
            type: pair.type,
          });
        });

        return {type: pair.type, value: kept || candidates[0]};
      });

      return;
    });
  }

  // Signatures must use the sighash type of their input when it has one
  sections.forEach((section, i) => {
    // Exit early when the section is not an input
    if (kinds[i] !== 'input') {
      return;
    }

    return checkInputSighashTypes({pairs: section.pairs});
  });

  // Each section is put into the standard order of its kinds once, at the end
  sections.forEach((section, i) => {
    const order = types.order[kinds[i]];

    // Partial signatures sort by key hash, as Bitcoin Core orders them
    const sortKeyOf = type => {
      if (kinds[i] !== 'input') {
        return type;
      }

      if (typeOfKey(type) !== types.input.partial_sig) {
        return type;
      }

      return hash160({data: type.subarray(1)});
    };

    // Kinds that are not in the standard order come after all of the others
    const ranked = section.pairs.map(pair => {
      const rank = order.indexOf(typeOfKey(pair.type));

      return {
        pair,
        rank: rank === notFound ? order.length : rank,
        sortKey: sortKeyOf(pair.type),
      };
    });

    // Pairs of the same kind are ordered by key, so PSBT order doesn't matter
    const sorted = ranked.toSorted((a, b) => {
      return a.rank - b.rank || compare(a.sortKey, b.sortKey);
    });

    sorted.forEach(n => pairs.push(n.pair));

    return pairs.push({separator: true});
  });

  // The combined pairs must also form a valid PSBT together
  const {psbt} = encodePsbt({pairs});

  return {psbt};
};
