const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const taprootKeyOrigins = require('./../../spends/taproot_key_origins');

// Test scenarios
const tests = {
  the_internal_key_and_leaf_keys_with_derivations_get_origins: {
    args: {
      derivations: new Map([
        [
          '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          {
            fingerprint: 'f00dbabe',
            path: "m/86'/1'/0'/0/0",
            public_key: '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
        [
          '089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          {
            fingerprint: 'f00dbabe',
            path: "m/86'/1'/0'/1/0",
            public_key: '089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          },
        ],
      ]),
      existing: [
        {
          fingerprint: 'f00dbabe',
          leaf_hashes: [
            '4242424242424242424242424242424242424242424242424242424242424242',
          ],
          path: undefined,
          public_key: '089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
        },
      ],
      internal_key: '989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f',
      leaves: [
        {
          control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6fb3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6dfa85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
          internal_key: '989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f',
          leaf_hash: '259a479a90b1dfe6735bc001c9c4b74fcf8600ee7c13b800af2d52a65dbedb06',
          merkle_root: '3c46605682fa824d909da992654fd035cd5c5e4db811eba74a52d41f215ae8b0',
          parity: 1,
          script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac',
          version: 192,
        },
        {
          control_block: 'c1989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f259a479a90b1dfe6735bc001c9c4b74fcf8600ee7c13b800af2d52a65dbedb06a85b2107f791b26a84e7586c28cec7cb61202ed3d01944d832500f363782d675',
          internal_key: '989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f',
          leaf_hash: 'b3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6df',
          merkle_root: '3c46605682fa824d909da992654fd035cd5c5e4db811eba74a52d41f215ae8b0',
          parity: 1,
          script: '20089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dcac209583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07fba529c',
          version: 192,
        },
      ],
    },
    msg: 'The internal key and leaf keys with derivations get origins',
    result: {
      derivations: [
        {
          fingerprint: 'f00dbabe',
          leaf_hashes: [
            '259a479a90b1dfe6735bc001c9c4b74fcf8600ee7c13b800af2d52a65dbedb06',
            '4242424242424242424242424242424242424242424242424242424242424242',
            'b3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6df',
          ],
          path: "m/86'/1'/0'/1/0",
          public_key: '089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
        },
        {
          fingerprint: 'f00dbabe',
          leaf_hashes: [
            'b3e675b4243ef1728f41928ded4dc9c6e414d8d46e4221d28c62881f45a2e6df',
          ],
          path: "m/86'/1'/0'/0/0",
          public_key: '9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
        },
      ],
    },
  },
  keys_without_derivations_get_no_origins: {
    args: {
      derivations: new Map([]),
      existing: [
        {
          fingerprint: 'd90c6a4f',
          path: undefined,
          public_key: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
        },
      ],
      internal_key: undefined,
      leaves: [],
    },
    msg: 'Keys without derivations get no origins',
    result: {
      derivations: [],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(taprootKeyOrigins(args), result, 'Got expected result');

    return;
  });
});
