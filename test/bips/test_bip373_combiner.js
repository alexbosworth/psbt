const {deepEqual} = require('node:assert').strict;
const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {combinePsbts} = require('./../../');
const {finalizePsbt} = require('./../../');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');

const flows = require('./macros/flows');
const scenarios = require('./macros/scenarios');

const {externalNonces} = flows;
const {externalPartials} = flows;
const {inputOf} = flows;
const {keys} = scenarios;
const {messageOf} = scenarios;
const {pks} = scenarios;
const {scenario} = scenarios;

const byKey = (a, b) => a.participant_key < b.participant_key ? -1 : 1;

// The nonces of an input in order of participant key
const noncesOf = psbt => {
  return (inputOf(psbt).musig2_public_nonces || []).sort(byKey);
};

// Nonces of each participant, each added to its own copy of a PSBT
const separateNonces = kind => {
  const spend = scenario(kind);

  const rounds = externalNonces({
    aggregate_key: spend.aggregate_key,
    leaf_hash: spend.leaf_hash,
    signers: keys,
  });

  const copies = rounds.map(round => updatePsbt({
    musig2_public_nonces: [round.update],
    psbt: spend.psbt,
  }).psbt);

  return {copies, rounds, spend};
};

// BIP 174 Combiner: the result must contain all of the key-value pairs
test('Combining nonces from each participant keeps every nonce', () => {
  const {copies, rounds} = separateNonces('internal key');

  const {psbt} = combinePsbts({psbts: copies});

  deepEqual(
    noncesOf(psbt).map(n => n.public_nonce),
    rounds.map(n => n.update).sort(byKey).map(n => n.public_nonce)
  );

  return;
});

// BIP 174 Combiner: Combine(fA(psbt), fB(psbt)) == fA(fB(psbt))
test('Combining MuSig2 nonces is the same as adding them in sequence', () => {
  const {copies, rounds, spend} = separateNonces('leaf key');

  const sequence = updatePsbt({
    musig2_public_nonces: rounds.map(n => n.update),
    psbt: spend.psbt,
  });

  equal(combinePsbts({psbts: copies}).psbt, sequence.psbt, 'Same PSBT');

  equal(
    combinePsbts({psbts: copies.slice().reverse()}).psbt,
    sequence.psbt,
    'Combining is commutative without conflicts'
  );

  return;
});

// BIP 174 Combiner: rounds done in separate copies combine to a spend
test('Partial signatures made in separate copies combine and finalize', () => {
  const {copies, rounds, spend} = separateNonces('derived internal key');
  const withNonces = combinePsbts({psbts: copies.slice(0, 2)}).psbt;

  // This signer adds its nonce and partial signature in its copy
  const signerCopy = signPsbt({
    network: 'regtest',
    psbt: withNonces,
    signing_keys: [keys[2].wif],
  }).psbt;

  const nonces = noncesOf(signerCopy);
  const signerNonce = nonces.find(n => n.participant_key === pks[2]);

  // Other participants sign in their own copies
  const otherCopies = rounds.slice(0, 2).map(round => {
    const [partial] = externalPartials({
      nonces,
      aggregate_key: spend.aggregate_key,
      keys: pks,
      message: messageOf(spend),
      rounds: [round],
      tweaks: spend.tweaks,
    });

    return updatePsbt({
      musig2_partial_signatures: [partial],
      musig2_public_nonces: [{...signerNonce, vin: 0}],
      psbt: withNonces,
    }).psbt;
  });

  const {psbt} = combinePsbts({psbts: [signerCopy, ...otherCopies]});

  const [witness] = flows.finalWitnesses(finalizePsbt({psbt}).psbt);

  equal(flows.isValidSignature({
    prevouts: spend.prevouts,
    psbt: spend.psbt,
    public_key: spend.signing_key,
    signature: witness[0],
  }), true, 'Combined partial signatures give a valid signature');

  return;
});

// BIP 174 Combiner: a field in only one PSBT is kept
test('A participants field in only one PSBT is kept by combining', () => {
  const spend = scenario('internal key');
  const bare = flows.fundedPsbt({spends: spend.prevouts}).psbt;

  const {psbt} = combinePsbts({psbts: [bare, spend.psbt]});

  deepEqual(inputOf(psbt).musig2_participants, [{
    aggregate_key: scenarios.aggregate,
    participant_keys: pks,
  }]);

  return;
});

// BIP 174 Combiner: conflicts may be resolved arbitrarily or refused
test('Conflicting nonces combine to one of the nonces or are refused', () => {
  const {copies, spend} = separateNonces('internal key');

  const [other] = externalNonces({
    aggregate_key: spend.aggregate_key,
    signers: [keys[0]],
  });

  const conflict = updatePsbt({
    musig2_public_nonces: [other.update],
    psbt: spend.psbt,
  }).psbt;

  let combined;

  try {
    combined = combinePsbts({psbts: [copies[0], conflict]}).psbt;
  } catch (err) {
    // BIP 174: the combiner may refuse to combine conflicting content
    return;
  }

  const [nonce] = noncesOf(combined);
  const options = [noncesOf(copies[0])[0], noncesOf(conflict)[0]];

  equal(noncesOf(combined).length, 1, 'One nonce for the key');
  equal(
    options.map(n => n.public_nonce).includes(nonce.public_nonce),
    true,
    'The nonce is one of the conflicting nonces'
  );

  return;
});

// BIP 174 Combiner: a signed PSBT combined with the unsigned PSBT
test('Combining a MuSig2 signed PSBT with its unsigned PSBT finalizes', () => {
  const spend = scenario('internal key with a script tree');

  const signed = signPsbt({
    network: 'regtest',
    psbt: spend.psbt,
    signing_keys: keys.map(n => n.wif),
  }).psbt;

  const {psbt} = combinePsbts({psbts: [spend.psbt, signed]});

  const [witness] = flows.finalWitnesses(finalizePsbt({psbt}).psbt);

  equal(flows.isValidSignature({
    prevouts: spend.prevouts,
    psbt: spend.psbt,
    public_key: spend.signing_key,
    signature: witness[0],
  }), true, 'Final signature is valid');

  return;
});

// BIP 174 Combiner: must not combine two different PSBTs
test('PSBTs of different transactions are not combined', () => {
  const first = scenario('internal key');
  const second = scenario('output key');

  throws(() => combinePsbts({psbts: [first.psbt, second.psbt]}));

  return;
});
