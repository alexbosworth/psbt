const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');

const networks = require('./../../psbts/networks');

// Run the tests
test('Network names are the names that decodeWif knows them by', () => {
  deepStrictEqual(networks, {
    bitcoin: 'btc',
    regtest: 'btcregtest',
    signet: 'btcsignet',
    testnet: 'btctestnet',
    testnet4: 'btctestnet4',
  });

  return;
});
