const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {createHash} = require('node:crypto');

const {derivePublicKey} = require('./../../bip32');
const {musig2ChainCode} = require('./../../bip32/constants');
const xpubVectors = require('./../fixtures/bip328_vectors');

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const bufferAsHex = buffer => buffer.toString('hex');
const checksumByteLength = 4;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const sha256 = data => createHash('sha256').update(data).digest();

// Decode a base58check encoded extended public key
const decodeXpub = xpub => {
  const number = [...xpub].reduce((sum, char) => {
    return sum * 58n + BigInt(alphabet.indexOf(char));
  },
  0n);

  const data = hexAsBuffer(number.toString(16).padStart(82 * 2, '0'));

  const payload = data.subarray(0, -checksumByteLength);

  const checksum = sha256(sha256(payload)).subarray(0, checksumByteLength);

  const encodedChecksum = data.subarray(-checksumByteLength);

  equal(bufferAsHex(encodedChecksum), bufferAsHex(checksum), 'Checksum');

  return {
    chain_code: payload.subarray(13, 45),
    public_key: payload.subarray(45, 78),
  };
};

// BIP 32 test vector steps from an extended public key to an unhardened child
const bip32Steps = [
  {
    child: 'xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ',
    msg: 'BIP 32 test vector 1 chain m/0H/1',
    parent: 'xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw',
    path: 'm/1',
  },
  {
    child: 'xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV',
    msg: 'BIP 32 test vector 1 chain m/0H/1/2H/2',
    parent: 'xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5',
    path: 'm/2',
  },
  {
    child: 'xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy',
    msg: 'BIP 32 test vector 1 chain m/0H/1/2H/2/1000000000',
    parent: 'xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV',
    path: 'm/1000000000',
  },
  {
    child: 'xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy',
    msg: 'BIP 32 test vector 1 chain m/0H/1/2H to m/0H/1/2H/2/1000000000',
    parent: 'xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5',
    path: 'm/2/1000000000',
  },
  {
    child: 'xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH',
    msg: 'BIP 32 test vector 2 chain m/0',
    parent: 'xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB',
    path: 'm/0',
  },
  {
    child: 'xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon',
    msg: 'BIP 32 test vector 2 chain m/0/2147483647H/1',
    parent: 'xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a',
    path: 'm/1',
  },
  {
    child: 'xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt',
    msg: 'BIP 32 test vector 2 chain m/0/2147483647H/1/2147483646H/2',
    parent: 'xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL',
    path: 'm/2',
  },
];

const [first] = bip32Steps;
const parent = decodeXpub(first.parent);

// Test scenarios
const tests = [
  ...bip32Steps.map(n => ({
    args: {...decodeXpub(n.parent), path: n.path},
    msg: n.msg,
    result: decodeXpub(n.child),
  })),
  {
    args: parent,
    msg: 'A missing path derives the key itself',
    result: {...parent, tweaks: []},
  },
  {
    args: {...parent, path: 'm'},
    msg: 'The master path derives the key itself',
    result: {...parent, tweaks: []},
  },
  {
    args: {
      chain_code: hexAsBuffer(musig2ChainCode),
      path: 'm/1/2',
      public_key: hexAsBuffer('030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4'),
    },
    msg: 'A BIP 373 internal key is derived from a MuSig2 aggregate key',
    result: {
      x_only: '8dd96ab858b259c518218c014a46eb4e6ac899e51c675ef774fbb68a8799ce2f',
    },
  },
  {
    args: {...parent, path: `m/1'`},
    err: 'ExpectedUnhardenedPathToDerivePublicKey',
    msg: 'A public key cannot derive a hardened child',
  },
  {
    args: {...parent, path: 'm/2147483648'},
    err: 'ExpectedUnhardenedPathToDerivePublicKey',
    msg: 'A public key cannot derive a hardened index',
  },
  {
    args: {...parent, path: '1/2'},
    err: 'ExpectedUnhardenedPathToDerivePublicKey',
    msg: 'A path starts with the master marker',
  },
  {
    args: {...parent, path: 'm/1/'},
    err: 'ExpectedUnhardenedPathToDerivePublicKey',
    msg: 'A path has no empty steps',
  },
  {
    args: {...parent, chain_code: parent.chain_code.subarray(1)},
    err: 'ExpectedChainCodeToDerivePublicKey',
    msg: 'A chain code is 32 bytes',
  },
  {
    args: {...parent, public_key: parent.public_key.subarray(1)},
    err: 'ExpectedCompressedPublicKeyToDerivePublicKey',
    msg: 'A public key is a compressed public key',
  },
];

// Run the tests
tests.forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => derivePublicKey(args), new Error(err), 'Got error');

      return;
    }

    const derived = derivePublicKey(args);

    if (!!result.x_only) {
      equal(bufferAsHex(derived.public_key.subarray(1)), result.x_only);

      return;
    }

    equal(bufferAsHex(derived.public_key), bufferAsHex(result.public_key));
    equal(bufferAsHex(derived.chain_code), bufferAsHex(result.chain_code));

    if (!!result.tweaks) {
      deepEqual(derived.tweaks, result.tweaks, 'Got expected tweaks');
    }

    return;
  });
});

// BIP 328 synthetic xpubs have the aggregate key and the MuSig2 chain code
xpubVectors.forEach((n, i) => {
  return test(`BIP 328 synthetic xpub test vector ${i}`, () => {
    const xpub = decodeXpub(n.xpub);

    equal(bufferAsHex(xpub.public_key), n.aggregate_pubkey, 'Aggregate key');
    equal(bufferAsHex(xpub.chain_code), musig2ChainCode, 'MuSig2 chain code');

    // The chain code is the hash of MuSig2MuSig2MuSig2
    const hash = sha256(Buffer.from('MuSig2MuSig2MuSig2'));

    equal(bufferAsHex(hash), musig2ChainCode, 'Chain code is a hash');

    return;
  });
});
