const {createHmac} = require('node:crypto');
const {execFile} = require('node:child_process');
const {promisify} = require('node:util');
const {randomBytes} = require('node:crypto');
const {setTimeout} = require('node:timers/promises');

const bitcoindRpc = require('./bitcoind_rpc');

const defaultImage = 'bitcoin/bitcoin:32.1';
const exec = promisify(execFile);
const host = '127.0.0.1';
const hmac = (key, data) => createHmac('sha256', key).update(data);
const interval = 100;
const rpcPort = '18443/tcp';
const times = 300;
const user = 'bitcoinrpc';

/** Spawn a regtest Bitcoin Core in Docker

  {
    [configuration]: [<Additional Bitcoin Core Argument String>]
  }

  @returns via Promise
  {
    kill: ({}) => <Kill Promise>
    rpc_pass: <RPC Password String>
    rpc_port: <RPC Port Number>
    rpc_user: <RPC Username String>
  }
*/
module.exports = async ({configuration}) => {
  const pass = randomBytes(32).toString('hex');
  const salt = randomBytes(16).toString('hex');

  const auth = `${user}:${salt}$${hmac(salt, pass).digest('hex')}`;

  // DOCKER_BITCOIND_VERSION can pick another version of the image
  const image = !process.env.DOCKER_BITCOIND_VERSION ?
    defaultImage :
    `bitcoin/bitcoin:${process.env.DOCKER_BITCOIND_VERSION}`;

  const {stdout} = await exec('docker', [
    'run', '--detach', '--rm',
    '--publish', `${host}::18443`, // Docker picks a free host port for RPC
    image,
    '--persistmempool=false',
    '--printtoconsole',
    '--regtest',
    '--rpcallowip=0.0.0.0/0',
    `--rpcauth=${auth}`,
    '--rpcbind=0.0.0.0',
    '--server',
    '--txindex',
    ...(configuration || []),
  ]);

  const id = stdout.trim();

  const kill = async ({}) => {
    await exec('docker', ['rm', '--force', id]);
  };

  try {
    const published = await exec('docker', ['port', id, rpcPort]);

    // The published address looks like 127.0.0.1:12345
    const [address] = published.stdout.trim().split('\n');

    const port = Number(address.split(':').pop());

    // Wait for Core to start answering RPC calls
    for (let attempt = 0;; attempt++) {
      try {
        await bitcoindRpc({
          host,
          pass,
          port,
          user,
          method: 'getblockchaininfo',
        });

        break;
      } catch (err) {
        if (attempt === times) {
          throw err;
        }

        await setTimeout(interval);
      }
    }

    return {kill, rpc_pass: pass, rpc_port: port, rpc_user: user};
  } catch (err) {
    // Stop the container when Core never comes up
    await kill({}).catch(() => {});

    throw err;
  }
};
