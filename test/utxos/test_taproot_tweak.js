const strictSame = require('node:assert').strict.deepStrictEqual;
const test = require('node:test');

const taprootTweak = require('./../../utxos/taproot_tweak');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');

// Test scenarios, from the BIP 341 wallet test vectors
const tests = {
  a_key_without_a_script_tree_is_tweaked_by_the_key_alone: {
    args: {
      internal_key: hexAsBuffer('d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d'),
    },
    msg: 'An internal key without a script tree is tweaked by the key alone',
    result: 'b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70',
  },
  a_key_with_a_script_tree_is_tweaked_with_the_tree_root: {
    args: {
      internal_key: hexAsBuffer('187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27'),
      merkle_root: '5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21',
    },
    msg: 'An internal key with a script tree is tweaked with its root',
    result: 'cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const {tweak} = taprootTweak(args);

    strictSame(bufferAsHex(tweak), result, 'Got expected tweak');

    return;
  });
});
