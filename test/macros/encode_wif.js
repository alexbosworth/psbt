const {createHash} = require('node:crypto');

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const {concat} = Buffer;
const {from} = Buffer;
const regtestWifVersion = 0xef;
const sha256 = data => createHash('sha256').update(data).digest();

/** Encode a private key as a regtest WIF for a compressed public key

  {
    private_key: <Private Key Buffer Object>
  }

  @returns
  {
    wif: <Base58Check Encoded WIF String>
  }
*/
module.exports = args => {
  const payload = concat([
    from([regtestWifVersion]),
    args.private_key,
    from([1]),
  ]);

  const data = concat([payload, sha256(sha256(payload)).subarray(0, 4)]);

  let number = BigInt(`0x${data.toString('hex')}`);
  let wif = '';

  // Base58 has no leading zero bytes to keep, since the version is not zero
  while (number > 0n) {
    wif = alphabet[Number(number % 58n)] + wif;
    number /= 58n;
  }

  return {wif};
};
