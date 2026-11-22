const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const inputSignatureHash = require('./../../sighash/input_signature_hash');

// Test scenarios
const tests = {
  a_witness_input_signature_hash_is_calculated: {
    args: {
      hashes: {
        outputs: Buffer.from('5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456', 'hex'),
        prevouts: Buffer.from('5eb3c03bda1725ede83a803281a7b62e69c5676b1bf354a5fd0311e1d065f568', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      is_witness: false,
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
      script: '76a914fc7250a211deddc70ee5a2738de5f07817351cef88ac',
      sighash: 1,
      tokens: 100000,
      vin: 0,
    },
    msg: 'A witness input signature hash is calculated',
    result: {
      hash: Buffer.from('9c91ab24d2ada2b7bf129021d5163dca02233f36480b62a83a1c9e8fae65b4da', 'hex'),
    },
  },
  a_legacy_input_signature_hash_is_calculated: {
    args: {
      hashes: {
        outputs: Buffer.from('f90e549aea66c16e0e4450591709eea44b729a128d50cfc64ac7809c0ed9406a', 'hex'),
        prevouts: Buffer.from('6e84de9dd231ab0a175655c15d2010284a0274ba8ef40b10fb080452e36144d9', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      is_witness: true,
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('4d7327b17a8a7304e36d7ac9006e2c9a5f7143a7855c31a7a139db40291db7c401000000', 'hex'),
        ],
        outputs: [
          Buffer.from('0000000000000000036a01aa', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      script: '76a9149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba88ac',
      sighash: 1,
      tokens: 70000,
      vin: 0,
    },
    msg: 'A legacy input signature hash is calculated',
    result: {
      hash: Buffer.from('fd65460509954d076387634a451606c99fab70d2fe75e7a54a8ea8d740c474bd', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(inputSignatureHash(args), result, 'Got expected result');

    return;
  });
});
