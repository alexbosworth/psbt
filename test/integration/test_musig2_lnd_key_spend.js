const {equal} = require('node:assert').strict;
const test = require('node:test');

const {spawnLightningCluster} = require('ln-docker-daemons');

const spendMusig2WithLnd = require('./../macros/spend_musig2_with_lnd');

// LND and signPsbt sign a key spend of a MuSig2 aggregate internal key
return test('MuSig2 spends an output without scripts with LND', async () => {
  const [{generate, kill, lnd}] = (await spawnLightningCluster({})).nodes;

  try {
    const spend = await spendMusig2WithLnd({generate, lnd, shape: 'key'});

    equal(spend.is_confirmed, true, 'The MuSig2 spend is confirmed');
  } finally {
    await kill({});
  }

  return;
});
