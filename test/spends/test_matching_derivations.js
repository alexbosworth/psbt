const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const matchingDerivations = require('./../../spends/matching_derivations');

// Test scenarios
const tests = {
  a_derivation_of_a_key_in_a_witness_script_is_matched: {
    args: {
      derivations: new Map([
        [
          '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/1",
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
        [
          '9c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/1",
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
        [
          '03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/2",
            public_key: '03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          },
        ],
        [
          '8fc41646791fde5e735579669de68e5acf8afeac',
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/2",
            public_key: '03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
          },
        ],
      ]),
      scripts: [
        Buffer.from('0020705230c30a7abdc1ceac1f8ed040da95506079ec2b678819e4a883e337d85c44', 'hex'),
        Buffer.from('512103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae', 'hex'),
      ],
    },
    msg: 'A derivation of a key in a witness script is matched',
    result: {
      derivations: [
        {
          fingerprint: 'd90c6a4f',
          path: "m/0'/0/2",
          public_key: '03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc',
        },
      ],
    },
  },
  a_derivation_of_a_key_hash_is_matched: {
    args: {
      derivations: new Map([
        [
          '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/0",
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
        [
          '9c4942a9f2efe4fb66fb2021c8e1b5e03b257cba',
          {
            fingerprint: 'd90c6a4f',
            path: "m/0'/0/0",
            public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
          },
        ],
      ]),
      scripts: [
        Buffer.from('00149c4942a9f2efe4fb66fb2021c8e1b5e03b257cba', 'hex'),
      ],
    },
    msg: 'A derivation of a key hash is matched',
    result: {
      derivations: [
        {
          fingerprint: 'd90c6a4f',
          path: "m/0'/0/0",
          public_key: '029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f',
        },
      ],
    },
  },
  without_derivations_nothing_is_matched: {
    args: {
      derivations: new Map([]),
      scripts: [
        Buffer.from('76a914285d3d34c3f32f670bb4453faeb22b31a7a8b51e88ac', 'hex'),
      ],
    },
    msg: 'Without derivations nothing is matched',
    result: {
      derivations: [],
    },
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    deepStrictEqual(matchingDerivations(args), result, 'Got expected result');

    return;
  });
});
