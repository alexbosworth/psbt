const {request} = require('node:http');

/** Make a JSON-RPC call to Bitcoin Core

  {
    host: <RPC Host String>
    method: <RPC Method Name String>
    [params]: [<RPC Parameter Object>] or <Named RPC Parameters Object>
    pass: <RPC Password String>
    port: <RPC Port Number>
    user: <RPC Username String>
    [wallet]: <Wallet Name String>
  }

  @returns via Promise
  <RPC Result Object>
*/
module.exports = args => new Promise((resolve, reject) => {
  const body = JSON.stringify({
    id: args.method,
    jsonrpc: '1.0',
    method: args.method,
    params: args.params || [],
  });

  const req = request({
    auth: `${args.user}:${args.pass}`,
    headers: {'content-type': 'application/json'},
    host: args.host,
    method: 'POST',
    path: !args.wallet ? '/' : `/wallet/${args.wallet}`,
    port: args.port,
  },
  res => {
    const chunks = [];

    res.on('data', chunk => chunks.push(chunk));

    res.on('end', () => {
      try {
        const {error, result} = JSON.parse(Buffer.concat(chunks).toString());

        // Bitcoin Core errors are returned with the method that failed
        if (!!error) {
          return reject(new Error(`${args.method}: ${error.message}`));
        }

        return resolve(result);
      } catch (err) {
        return reject(new Error(`${args.method}: HTTP ${res.statusCode}`));
      }
    });
  });

  req.on('error', reject);

  req.end(body);
});
