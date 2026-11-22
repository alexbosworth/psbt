const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const taprootSharedHashes = require('./../../sighash/taproot_shared_hashes');

// Test scenarios
const tests = {
  spent_amounts_and_scripts_are_hashed_when_known: {
    args: {
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('25b5ed5b7dbb5bb8759f6a229111905a5e62545db16816390c80ce756828a85f00000000', 'hex'),
        ],
        outputs: [],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: [
        {
          script: '76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac',
          tokens: 100000,
        },
      ],
    },
    msg: 'Spent amounts and scripts are hashed when known',
    result: {
      amounts: Buffer.from('184c0ede118ec8cd31f699524bae48a81ed01ded5f8d08f2f4ff4286b33b0270', 'hex'),
      outputs: Buffer.from('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'hex'),
      prevouts: Buffer.from('805b9cacde5501aa7b0b7d65b341b1da770b6848334216a62a30c1d5214a4bbd', 'hex'),
      scripts: Buffer.from('2f4085b4ce9ad8595c8ebee293ff21a5d1763c3fb50394d747665fc76c014f2d', 'hex'),
      sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
    },
  },
  spent_amounts_and_scripts_are_not_hashed_when_unknown: {
    args: {
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('0000000000000000036a01aa', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      spent: [
        {},
      ],
    },
    msg: 'Spent amounts and scripts are not hashed when unknown',
    result: {
      outputs: Buffer.from('fcab0130b8a44ad5a26c51045417baab63636886140d7481fd4edb79ed45f14c', 'hex'),
      prevouts: Buffer.from('18e9e8dc48ff23fe7c40ee7a8a37980379f0c32a21f2c20d6f8694a1d49e2d89', 'hex'),
      sequences: Buffer.from('ad95131bc0b799c0b1af477fb14fcf26a6a9f76079e48bf090acb7e8367bfd0e', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(taprootSharedHashes(args), result, 'Got expected result');

    return;
  });
});
