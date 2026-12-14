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

These files are from the bitcoin/bips repository at commit
c1adae92e056679a24d0849d46a9909e5f3cbf93:

- `bip327_*_vectors.json`: the BIP 327 MuSig2 test vectors, copied unchanged
    from `bip-0327/vectors/`, where BIP 327 is licensed BSD-3-Clause
- `bip328_vectors.json`: the BIP 328 MuSig2 aggregate key derivation test
    vectors, copied unchanged from `bip-0328/vectors.json`, where BIP 328 is
    licensed CC0-1.0
- `bip373_psbts.json`: the BIP 373 MuSig2 PSBT test vectors, with the
    participant keys that they use, taken from the text of BIP 373, which is
    licensed CC0-1.0
- `bip390_musig_descriptors.json`: the BIP 390 `musig()` descriptor test
    vectors and the scripts that they produce, taken from the text of BIP 390,
    which is licensed CC0-1.0

The BIP 32 test vectors in `test/bip32/test_derive_public_key.js` are from
BIP 32, which is licensed CC0-1.0.
