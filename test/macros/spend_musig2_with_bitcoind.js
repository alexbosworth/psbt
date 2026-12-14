const {equal} = require('node:assert').strict;
const {randomBytes} = require('node:crypto');

const {pointFromScalar} = require('tiny-secp256k1');

const bitcoindRpc = require('./bitcoind_rpc');
const {decodePsbt} = require('./../../');
const encodeWif = require('./encode_wif');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {signPsbt} = require('./../../');

const base64AsHex = base64 => Buffer.from(base64, 'base64').toString('hex');
const bufferAsHex = buffer => buffer.toString('hex');
const {from} = Buffer;
const hexAsBase64 = hex => Buffer.from(hex, 'hex').toString('base64');
const maturity = 101;
const sendAmount = 0.001;
const spendAmount = 0.00099;
const walletName = 'musig2';

/** Spend a taproot output of a BIP 390 musig() descriptor of a Bitcoin Core
  wallet key and a key that signPsbt signs with, then confirm the spend

  The shape is how the aggregate key is used:
  - key: the internal key of an output without scripts
  - leaf: the key of a leaf script

  {
    host: <RPC Host String>
    pass: <RPC Password String>
    port: <RPC Port Number>
    shape: <Output Shape String>
    user: <RPC Username String>
  }

  @returns via Promise
  {
    is_confirmed: <Spend Is Confirmed Bool>
  }
*/
module.exports = async ({host, pass, port, shape, user}) => {
  const rpc = (method, params) => bitcoindRpc({
    host,
    method,
    params,
    pass,
    port,
    user,
    wallet: walletName,
  });

  await bitcoindRpc({
    host,
    pass,
    port,
    user,
    method: 'createwallet',
    params: [walletName],
  });

  const coreKey = encodeWif({private_key: randomBytes(32)}).wif;
  const privateKey = randomBytes(32);

  const localKey = bufferAsHex(from(pointFromScalar(privateKey, true)));

  // A key that neither signer signs with, for the internal key of a leaf
  const otherKey = bufferAsHex(from(pointFromScalar(randomBytes(32), true)));

  // The Core key is a WIF in the descriptor, so the Core wallet signs with it
  const musig = `musig(${coreKey},${localKey})`;

  const descriptor = {
    key: `tr(${musig})`,
    leaf: `tr(${otherKey.slice(2)},pk(${musig}))`,
  }[shape];

  const info = await rpc('getdescriptorinfo', [descriptor]);

  const [imported] = await rpc('importdescriptors', [[{
    desc: `${descriptor}#${info.checksum}`,
    timestamp: 'now',
  }]]);

  equal(imported.success, true, 'Core imports the musig() descriptor');

  const [address] = await rpc('deriveaddresses', [info.descriptor]);

  // Make coins for Core to fund the output with
  const miningAddress = await rpc('getnewaddress', ['', 'bech32m']);

  await rpc('generatetoaddress', [maturity, miningAddress]);

  const fundingId = await rpc('sendtoaddress', [address, sendAmount]);

  await rpc('generatetoaddress', [1, miningAddress]);

  const funding = await rpc('getrawtransaction', [fundingId, true]);

  const vout = funding.vout.findIndex(n => {
    return n.scriptPubKey.address === address;
  });

  // The spend pays back to the Core wallet
  const destination = await rpc('getnewaddress', ['', 'bech32m']);

  // Core 32 makes BIP 370 version 2 PSBTs unless version 0 is asked for
  const unsigned = await rpc('createpsbt', {
    inputs: [{vout, txid: fundingId}],
    outputs: [{[destination]: spendAmount}],
    psbt_version: 0,
  });

  // Core adds the spent output, the participants and its public nonce
  const withCoreNonce = await rpc('walletprocesspsbt', [
    unsigned,
    true,
    'DEFAULT',
    true,
    false,
  ]);

  const [input] = decodePsbt({psbt: base64AsHex(withCoreNonce.psbt)}).inputs;

  equal(!!input.musig2_participants, true, 'Core adds the participants');
  equal(input.musig2_public_nonces.length, 1, 'Core adds its public nonce');

  // The local key signs as the last signer, with a deterministic nonce
  const signed = signPsbt({
    network: 'regtest',
    psbt: base64AsHex(withCoreNonce.psbt),
    signing_keys: [encodeWif({private_key: privateKey}).wif],
  });

  const [signedInput] = decodePsbt({psbt: signed.psbt}).inputs;

  equal(signedInput.musig2_partial_signatures.length, 1, 'signPsbt signs');

  // Core signs once it has the nonce of the local key
  const withCorePartial = await rpc('walletprocesspsbt', [
    hexAsBase64(signed.psbt),
    true,
    'DEFAULT',
    true,
    false,
  ]);

  const finalized = finalizePsbt({
    psbt: base64AsHex(withCorePartial.psbt),
  });

  const {transaction} = extractTransaction({psbt: finalized.psbt});

  // Core finalizes the same PSBT, which has to be the same transaction
  const coreFinalized = await rpc('finalizepsbt', [withCorePartial.psbt]);

  equal(coreFinalized.complete, true, 'Core finalizes the MuSig2 spend');
  equal(transaction, coreFinalized.hex, 'Core finalizes the same spend');

  const id = await rpc('sendrawtransaction', [transaction]);

  await rpc('generatetoaddress', [1, miningAddress]);

  const spend = await rpc('gettransaction', [id]);

  return {is_confirmed: spend.confirmations > 0};
};
