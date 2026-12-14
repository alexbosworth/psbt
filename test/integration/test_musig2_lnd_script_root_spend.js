const {equal} = require('node:assert').strict;
const test = require('node:test');

const {spawnLightningCluster} = require('ln-docker-daemons');

const spendMusig2WithLnd = require('./../macros/spend_musig2_with_lnd');

// The MuSig2 aggregate key is an internal key that commits to a script
return test('MuSig2 spends a key with a script tree with LND', async () => {
  const [{generate, kill, lnd}] = (await spawnLightningCluster({})).nodes;

  try {
    const spend = await spendMusig2WithLnd({generate, lnd, shape: 'root'});

    equal(spend.is_confirmed, true, 'The MuSig2 spend is confirmed');
  } finally {
    await kill({});
  }

  return;
});
