# Test Vectors

These files are copied unchanged from Bitcoin Core, which distributes them
under the MIT license, at commit 19128e8b77553e4362fcbf3cb8f3f7dc5a2e4253.

- `bitcoin_core_rpc_psbt.json`: `test/functional/data/rpc_psbt.json`
- `bip341_wallet_vectors.json`: `src/test/data/bip341_wallet_vectors.json`,
    the BIP 341 wallet test vectors
- `bitcoin_core_sighash.json`: `src/test/data/sighash.json`

`bip353_dnssec_proofs.json` holds the example `PSBT_OUT_DNSSEC_PROOF` values
of BIP 353, split into their name and proof. They are from the bitcoin/bips
repository at commit 0eb2775bd8fffe05fabc61a6a263db0f9f503a1a, where BIP 353
is licensed CC0-1.0. Two of them are invalid BIP 353 proofs, but every one is
well formed.
