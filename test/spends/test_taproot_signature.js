const {deepStrictEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const {notEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const crypto = require('node:crypto');
const {mock} = require('node:test');

// Signatures are made without randomness so that they are always the same
const random = mock.method(crypto, 'randomBytes', size => Buffer.alloc(size));

const {isValidSchnorrSignature} = require('./../../signatures');
const taprootSignature = require('./../../spends/taproot_signature');
const {taprootSignatureHash} = require('./../../sighash');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keyOf = script => hexAsBuffer(script).subarray(2);

// Test scenarios
const tests = {
  a_signature_with_a_sighash_type_ends_with_its_sighash_type: {
    args: {
      hashes: {
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('fa82350227db406b5eae4a2fa2b6fe47e10c8a2fc1b34a167cb6a2c2ac3df066', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000', 'hex'),
          Buffer.from('b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      private_key: Buffer.from('ee1b0034be8ba6d906648c554a5ac41491682eb7a0c3cd19d92688a64b46e957', 'hex'),
      sighash_type: 131,
      spent: {
        script: '51209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f',
        tokens: 100000,
      },
      vin: 0,
    },
    msg: 'A signature with a sighash type ends with its sighash type',
    result: {
      signature: '0bafb9c4b43822db9ab455bca6f40b1f94b1bde26d02f7078f26f54f81ae70373cce70342b92d315766d3104736577e466756a9b769353b0f39671796e72e16b83',
    },
  },
  a_signature_with_the_default_sighash_type_has_no_sighash_byte: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('e95976c09370aea3aa33167aec42fd5d1f9ca9773c20bd740d09524f85cbc513', 'hex'),
        scripts: Buffer.from('7b980705c285baad794685c78e69dd6a8a2b1d3801dceb862e28ab6c160c539d', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      private_key: Buffer.from('ee1b0034be8ba6d906648c554a5ac41491682eb7a0c3cd19d92688a64b46e957', 'hex'),
      sighash_type: undefined,
      spent: {
        script: '51209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f',
        tokens: 100000,
      },
      vin: 0,
    },
    msg: 'A signature with the default sighash type has no sighash byte',
    result: {
      signature: '310d5d1f2f0518cc3a0d461d957844f2ca7063e784cab35cf002cd2156d064d7bc1301d0a171f2d7a5b2b6f018f8afc5c32ff0c9e458d68d14ac5484d9b3c274',
    },
  },
  an_undefined_sighash_type_is_not_signed: {
    args: {
      hashes: {
        amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('e95976c09370aea3aa33167aec42fd5d1f9ca9773c20bd740d09524f85cbc513', 'hex'),
        scripts: Buffer.from('7b980705c285baad794685c78e69dd6a8a2b1d3801dceb862e28ab6c160c539d', 'hex'),
        sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
      },
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      private_key: Buffer.from('ee1b0034be8ba6d906648c554a5ac41491682eb7a0c3cd19d92688a64b46e957', 'hex'),
      sighash_type: 4,
      spent: {
        script: '51209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'UnsupportedSigHashTypeToSign',
    msg: 'An undefined sighash type is not signed',
  },
  a_key_spend_without_the_outputs_of_every_input_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('fa82350227db406b5eae4a2fa2b6fe47e10c8a2fc1b34a167cb6a2c2ac3df066', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000', 'hex'),
          Buffer.from('b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      private_key: Buffer.from('ee1b0034be8ba6d906648c554a5ac41491682eb7a0c3cd19d92688a64b46e957', 'hex'),
      sighash_type: undefined,
      spent: {
        script: '51209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f',
        tokens: 100000,
      },
      vin: 0,
    },
    err: 'ExpectedSpentOutputsOfInputsToHashTaprootSignature',
    msg: 'A key spend without the outputs of every input is rejected',
  },
  sighash_single_without_an_output_at_the_index_is_rejected: {
    args: {
      hashes: {
        amounts: Buffer.from('5d1e0ce0a49dbf890770b4e728f0e37e00b10a1e1f68f4a6bbbc27b93d81b6b5', 'hex'),
        outputs: Buffer.from('b2ccf6a003b3b5519398d6465b4f388906f336631a95a5700881302a4020e9d8', 'hex'),
        prevouts: Buffer.from('fa82350227db406b5eae4a2fa2b6fe47e10c8a2fc1b34a167cb6a2c2ac3df066', 'hex'),
        scripts: Buffer.from('020e1728941c0e213a2e277a8b2d8c0925eb9110a52a41782045ad3c8b51c9aa', 'hex'),
        sequences: Buffer.from('12a3ae445661ce5dee78d0650d33362dec29c4f82af05e7e57fb595bbbacf0ca', 'hex'),
      },
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000', 'hex'),
          Buffer.from('b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b200000000', 'hex'),
        ],
        outputs: [
          Buffer.from('50c30000000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      private_key: Buffer.from('ee1b0034be8ba6d906648c554a5ac41491682eb7a0c3cd19d92688a64b46e957', 'hex'),
      sighash_type: 3,
      spent: {
        script: '51209ccc1cfb098556122565534573f28f154e06805cad2ccc7d8fc69dd3e002500f',
        tokens: 100000,
      },
      vin: 1,
    },
    err: 'ExpectedOutputForInputSigningWithSigHashSingle',
    msg: 'SIGHASH_SINGLE without an output at the index is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => taprootSignature(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(taprootSignature(args), result, 'Got expected result');

    return;
  });
});

test('Auxiliary randomness changes a signature that stays valid', () => {
  const {args, result} =
    tests.a_signature_with_the_default_sighash_type_has_no_sighash_byte;

  // The signature is made with random data that is not all zero
  random.mock.mockImplementationOnce(size => Buffer.alloc(size, 1));

  const {signature} = taprootSignature(args);

  const {hash} = taprootSignatureHash({
    hashes: args.hashes,
    parts: args.parts,
    sighash: 0,
    spent: args.spent,
    vin: args.vin,
  });

  const isValid = isValidSchnorrSignature({
    hash,
    public_key: keyOf(args.spent.script),
    signature: hexAsBuffer(signature),
  });

  notEqual(signature, result.signature, 'Got another signature');
  equal(isValid, true, 'Got a valid signature');

  return;
});
