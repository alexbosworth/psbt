const {equal} = require('node:assert').strict;
const test = require('node:test');

const spawnBitcoindDocker = require('./../macros/spawn_bitcoind_docker');
const spendWithBitcoind = require('./../macros/spend_musig2_with_bitcoind');

// Regtest has no fee estimates, so the wallet needs a fallback fee rate
const configuration = ['--fallbackfee=0.0001'];
const host = '127.0.0.1';

// Core and signPsbt sign a key spend of a musig() descriptor output
return test('MuSig2 spends an output without scripts with Core', async () => {
  const bitcoind = await spawnBitcoindDocker({
    configuration,
    is_wallet_enabled: true,
  });

  try {
    const spend = await spendWithBitcoind({
      host,
      pass: bitcoind.rpc_pass,
      port: bitcoind.rpc_port,
      shape: 'key',
      user: bitcoind.rpc_user,
    });

    equal(spend.is_confirmed, true, 'The MuSig2 spend is confirmed');
  } finally {
    await bitcoind.kill({});
  }

  return;
});
