const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const lowRSignature = require('./../../signatures/low_r_signature');

// Test scenarios
const tests = {
  a_signature_with_a_low_r_value_is_made: {
    args: {
      hash: Buffer.from('ff089a1634a922b1dc623aca50b2b922c1487786bae4476ab1ade9897ea65d5f', 'hex'),
      private_key: Buffer.from('a4ed1609f90afbb52e37b44a0c548aed5c878bc0f029fc9a1131c4402e9234e0', 'hex'),
    },
    msg: 'A signature with a low R value is made',
    result: {
      signature: Buffer.from('631a989fe738a92ad01986023312c19214fe2802b39e5cbc1ac3678806c692c339db6c387bd267716dfdb3d4d8da50b8e85d213326ba7c7daaa4c0ce41eb9223', 'hex'),
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(lowRSignature(args), result, 'Got expected result');

    return;
  });
});
