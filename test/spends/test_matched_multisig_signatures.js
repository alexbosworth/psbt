const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {matchedMultisigSignatures} = require('./../../spends');

// Test scenarios
const tests = {
  multisig_signatures_are_matched_to_the_keys_that_made_them: {
    args: {
      hashes: {
        outputs: Buffer.from('b1671894d0b06783d65d30cbcbef55f8b3fef9aab5d903461b5110f2c2611bb0', 'hex'),
        prevouts: Buffer.from('1268b5abda84d02336bc6ce5cccf0f9b2a991ff17ad769e472b5a2e37cadd340', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      is_witness: true,
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('d784dfdb66c2070da46d63b960d35295336f0b019d616ff6db66963ad5e60fdb00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('905f0100000000001600147777777777777777777777777777777777777777', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('02000000', 'hex'),
      },
      script: '522102a9d8ba97b259e91f125fbb28c80e81f03f03906aef69227904c9cc2313db8b4721022cd20d6cb969057175898c0e77a51d273665b821c34d3661d8d6d61eebe64d73210253b44dc64f74c170142bc62951349b88c4e2cc35b7d9a7f4827b07e84a288e5c53ae',
      signatures: [
        '304402203168ee20a5ed8ddaf25d17a3ec2764256846178906c9829426e17a328bfab93f0220294675cd717c5d481f80fc346063c3180275f94a1d4e93ad5405baed60b790f201',
        '3045022100f2d4ef831feb7f5a208a0967ee2f5421743c1c081dc6fd28f139e5ce766d485702200c7bb0dc0387de611baf93a066077d2fd29de4273e56cb988d726deff42d4da001',
      ],
      tokens: 100000,
      vin: 0,
    },
    msg: 'Multisig signatures are matched to the keys that made them',
    result: {
      signatures: [
        {
          hash_type: 1,
          public_key: '02a9d8ba97b259e91f125fbb28c80e81f03f03906aef69227904c9cc2313db8b47',
          signature: '304402203168ee20a5ed8ddaf25d17a3ec2764256846178906c9829426e17a328bfab93f0220294675cd717c5d481f80fc346063c3180275f94a1d4e93ad5405baed60b790f201',
        },
        {
          hash_type: 1,
          public_key: '0253b44dc64f74c170142bc62951349b88c4e2cc35b7d9a7f4827b07e84a288e5c',
          signature: '3045022100f2d4ef831feb7f5a208a0967ee2f5421743c1c081dc6fd28f139e5ce766d485702200c7bb0dc0387de611baf93a066077d2fd29de4273e56cb988d726deff42d4da001',
        },
      ],
    },
  },
  a_signature_that_is_not_valid_for_any_key_is_rejected: {
    args: {
      hashes: {
        outputs: Buffer.from('f90e549aea66c16e0e4450591709eea44b729a128d50cfc64ac7809c0ed9406a', 'hex'),
        prevouts: Buffer.from('b510267fdf86b30c440c9773a09ec28b8551dd616767ced4418f8db7c4ff4a4f', 'hex'),
        sequences: Buffer.from('3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044', 'hex'),
      },
      is_witness: true,
      parts: {
        locktime: Buffer.from('00000000', 'hex'),
        outpoints: [
          Buffer.from('1d815087f321cc78995d3633a360bcbbca27f8aff6e342472f0df294180eb69c00000000', 'hex'),
        ],
        outputs: [
          Buffer.from('0000000000000000036a01aa', 'hex'),
        ],
        sequences: [
          Buffer.from('ffffffff', 'hex'),
        ],
        version: Buffer.from('01000000', 'hex'),
      },
      script: '51210202020202020202020202020202020202020202020202020202020202020202022103030303030303030303030303030303030303030303030303030303030303030352ae',
      signatures: [
        '3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303001',
      ],
      tokens: 50000,
      vin: 0,
    },
    err: 'ExpectedValidMultisigSignaturesToConvertTransaction',
    msg: 'A signature that is not valid for any key is rejected',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      const call = () => matchedMultisigSignatures(args);

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    const got = matchedMultisigSignatures(args);

    deepStrictEqual(got, result, 'Got expected result');

    return;
  });
});
