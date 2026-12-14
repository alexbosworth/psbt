const {equal} = require('node:assert').strict;
const {randomBytes} = require('node:crypto');
const test = require('node:test');
const {throws} = require('node:assert').strict;

const {decodeWif} = require('@alexbosworth/blockchain');

const {aggregateKeys} = require('./../../musig2');
const {aggregateNonces} = require('./../../musig2');
const {combinePsbts} = require('./../../');
const {decodePsbt} = require('./../../');
const encodePsbt = require('./../../psbts/encode_psbt');
const {extractTransaction} = require('./../../');
const {finalizePsbt} = require('./../../');
const {generateNonce} = require('./../../musig2');
const {musig2Sessions} = require('./../../');
const {partialSign} = require('./../../musig2');
const psbtSections = require('./../../psbts/psbt_sections');
const {signPsbt} = require('./../../');
const {updatePsbt} = require('./../../');
const vectors = require('./../fixtures/bip373_psbts');

const bufferAsHex = buffer => buffer.toString('hex');
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keys = vectors.participants.map(n => n.public_key.toLowerCase());
const mainnetKeys = vectors.participants.map(n => n.mainnet_wif);
const network = 'bitcoin';
const testnetKeys = vectors.participants.map(n => n.testnet_wif);
const xOnlyOf = key => key.slice(2);

// The private keys of the participants, for signing outside of signPsbt
const privateKeys = mainnetKeys.map(wif => {
  return decodeWif({wif, network: 'btc'}).private_key;
});

// The vectors of each spend, with the participants, nonces and signatures
const spends = vectors.valid.filter(n => /^Spend/.test(n.description));
const keysOnly = spends.filter(n => /pubkeys only/.test(n.description));
const signedSpends = spends.filter(n => /all partial/.test(n.description));
const withNonces = spends.filter(n => /all pubnonces/.test(n.description));

// Remove the pairs of some types from the inputs and outputs of a PSBT
const withoutPairs = ({inputs, outputs, psbt}) => {
  const pairs = [];

  const {sections} = psbtSections({psbt});

  const inputsCount = decodePsbt({psbt}).inputs.length;

  sections.forEach((section, i) => {
    const isInput = i > 0 && i <= inputsCount;
    const isOutput = i > inputsCount;

    section
      .filter(({type}) => {
        if (isInput) {
          return !inputs({type});
        }

        if (isOutput) {
          return !outputs({type});
        }

        return true;
      })
      .forEach(pair => pairs.push(pair));

    return pairs.push({separator: true});
  });

  return encodePsbt({pairs}).psbt;
};

const isType = code => ({type}) => type[0] === code;
const never = () => false;

// The final signature of the input of a PSBT, as hex
const finalSignature = psbt => {
  const [input] = decodePsbt({psbt}).inputs;

  if (!!input.taproot_key_spend_sig) {
    return input.taproot_key_spend_sig;
  }

  const [signature] = input.taproot_script_signatures || [];

  return !!signature ? signature.signature : undefined;
};

// The final transaction of a signed PSBT has a valid signature
const isSpendable = psbt => {
  const {transaction} = extractTransaction({psbt: finalizePsbt({psbt}).psbt});

  return !!transaction;
};

test('BIP 373 participants aggregate to the aggregate key', () => {
  const {point} = aggregateKeys({
    public_keys: keys.map(hexAsBuffer),
    tweaks: [],
  });

  equal(bufferAsHex(point), vectors.aggregate_key, 'Got aggregate key');

  return;
});

vectors.valid.forEach(({description, psbt}) => {
  return test(`BIP 373 valid PSBT decodes: ${description}`, () => {
    const decoded = decodePsbt({psbt});

    const fields = [...decoded.inputs, ...decoded.outputs].flatMap(n => {
      return n.musig2_participants || [];
    });

    // The participants of each PSBT are the participants of the vectors
    equal(fields.length, 1, 'One aggregate key has participants');

    const [participants] = fields;

    equal(participants.aggregate_key, vectors.aggregate_key, 'Aggregate key');
    equal(participants.participant_keys.join(), keys.join(), 'Participants');

    return;
  });
});

// The invalid vectors have the field errors that Bitcoin Core rejects
const invalidErrors = {
  'PSBT with an x-only input participant pubkey':
    'ExpectedValidSizeForMusig2ParticipantPublicKeys',
  'PSBT with an x-only output participant pubkey':
    'ExpectedValidSizeForMusig2ParticipantPublicKeys',
  'PSBT with an x-only participant pubkey in partial sig keydata':
    'ExpectedValidKeySizeForMusig2Field',
  'PSBT with an x-only participant pubkey in public nonce keydata':
    'ExpectedValidKeySizeForMusig2Field',
  'PSBT with invalid partial sig valuedata length':
    'ExpectedValidSizeForMusig2PartialSignature',
  'PSBT with invalid public nonce valuedata length':
    'ExpectedValidSizeForMusig2PublicNonce',
  'PSBT with x-only aggregate pubkey in input participant pubkeys keydata':
    'ExpectedValidKeySizeForMusig2Field',
  'PSBT with x-only aggregate pubkey in output participant pubkeys keydata':
    'ExpectedValidKeySizeForMusig2Field',
  'PSBT with x-only aggregate pubkey in partial sig keydata':
    'ExpectedValidKeySizeForMusig2Field',
  'PSBT with x-only aggregate pubkey in public nonce keydata':
    'ExpectedValidKeySizeForMusig2Field',
};

vectors.invalid.forEach(({description, psbt}) => {
  return test(`BIP 373 invalid PSBT is rejected: ${description}`, () => {
    throws(
      () => decodePsbt({psbt}),
      new Error(invalidErrors[description]),
      'Got expected error'
    );

    return;
  });
});

// An updater adds the participants of the aggregate key
vectors.valid
  .filter(n => /participant pubkeys only|^Receiving/.test(n.description))
  .forEach(({description, psbt}) => {
    return test(`BIP 373 updater adds participants: ${description}`, () => {
      const stripped = withoutPairs({
        psbt,
        inputs: isType(0x1a),
        outputs: isType(0x08),
      });

      const updated = updatePsbt({
        psbt: stripped,
        musig2_participants: [{participant_keys: keys}],
      });

      equal(updated.psbt, psbt, 'Participants are added');

      // Participants that are not used by the PSBT are not added
      const unused = updatePsbt({
        psbt: stripped,
        musig2_participants: [{participant_keys: keys.slice(1)}],
      });

      equal(unused.psbt, stripped, 'Unused participants are not added');

      // An update with the participants already there changes nothing
      const again = updatePsbt({
        psbt,
        musig2_participants: [{participant_keys: keys}],
      });

      equal(again.psbt, psbt, 'Participants are set again');

      return;
    });
  });

// An updater adds the key origins of participant keys with a derivation
vectors.valid
  .filter(n => /participant pubkeys only|^Receiving/.test(n.description))
  .forEach(({description, psbt}) => {
    return test(`BIP 373 updater adds origins: ${description}`, () => {
      const decoded = decodePsbt({psbt});

      // The participant key origins of the vector
      const origins = [...decoded.inputs, ...decoded.outputs]
        .flatMap(n => n.bip32_derivations || [])
        .filter(n => keys.map(xOnlyOf).includes(n.public_key));

      const isParticipantOrigin = ({type}) => {
        const key = bufferAsHex(type.subarray(1));

        return keys.map(xOnlyOf).includes(key);
      };

      const stripped = withoutPairs({
        psbt,
        inputs: n => {
          const isOrigin = isType(0x16)(n) && isParticipantOrigin(n);

          return isType(0x1a)(n) || isOrigin;
        },
        outputs: n => {
          const isOrigin = isType(0x07)(n) && isParticipantOrigin(n);

          return isType(0x08)(n) || isOrigin;
        },
      });

      const updated = updatePsbt({
        psbt: stripped,
        bip32_derivations: keys.map(key => {
          const origin = origins.find(n => n.public_key === xOnlyOf(key));

          return {fingerprint: origin.fingerprint, public_key: key};
        }),
        musig2_participants: [{participant_keys: keys}],
      });

      // Key origins are added after existing origins, so keys are sorted
      const sorted = psbt => combinePsbts({psbts: [psbt]}).psbt;

      equal(sorted(updated.psbt), sorted(psbt), 'Participants and origins');

      return;
    });
  });

// Aggregating the partial signatures gives Bitcoin Core's signatures
signedSpends.forEach(({description, psbt}) => {
  return test(`BIP 373 partial signatures aggregate: ${description}`, () => {
    const expected = finalSignature(psbt);

    const unsigned = withoutPairs({
      psbt,
      inputs: n => isType(0x13)(n) || isType(0x14)(n),
      outputs: never,
    });

    equal(finalSignature(unsigned), undefined, 'Signature is removed');

    const {psbt: finalized} = finalizePsbt({psbt: unsigned});

    const [input] = decodePsbt({psbt: finalized}).inputs;

    // Bitcoin Core's signature is made again when it is in the vector
    if (!!expected) {
      equal(input.final_scriptwitness.slice(2, 130), expected, 'Signature');
    }

    // The PSBT finalized with the vector's signature is the same
    if (!!expected) {
      equal(finalizePsbt({psbt}).psbt, finalized, 'Same final PSBT');
    }

    const {transaction} = extractTransaction({psbt: finalized});

    equal(!!transaction, true, 'Transaction is extracted');

    // A signer aggregates the signatures too, when it has nothing to sign
    const signed = signPsbt({network, psbt: unsigned, signing_keys: []});

    equal(finalSignature(signed.psbt).length, 128, 'Signer aggregates');

    if (!!expected) {
      equal(finalSignature(signed.psbt), expected, 'Signer signature');
    }

    return;
  });
});

// An invalid partial signature is not aggregated
signedSpends.forEach(({description, psbt}) => {
  return test(`BIP 373 invalid partial signature: ${description}`, () => {
    const {sections} = psbtSections({psbt});

    const pairs = [];

    // Change the partial signature of the last participant
    sections.forEach((section, i) => {
      section.forEach(pair => {
        if (i !== 1 || pair.type[0] !== 0x1c || !pair.type.subarray(1, 34)
          .equals(hexAsBuffer(keys[2]))) {
          return pairs.push(pair);
        }

        const value = Buffer.from(pair.value);

        value[31] ^= 1;

        return pairs.push({type: pair.type, value});
      });

      return pairs.push({separator: true});
    });

    const unsigned = withoutPairs({
      psbt: encodePsbt({pairs}).psbt,
      inputs: n => isType(0x13)(n) || isType(0x14)(n),
      outputs: never,
    });

    throws(
      () => finalizePsbt({psbt: unsigned}),
      new Error('ExpectedValidMusig2PartialSignature'),
      'An invalid partial signature stops finalizing'
    );

    // A signer does not aggregate an invalid partial signature
    const signed = signPsbt({network, psbt: unsigned, signing_keys: []});

    equal(signed.psbt, unsigned, 'An invalid partial signature is skipped');

    // A partial finalize leaves the input as it is
    const partial = finalizePsbt({is_partial: true, psbt: unsigned});

    equal(partial.psbt, unsigned, 'The input is left as it is');

    return;
  });
});

// Signers with every key sign the input in one call
keysOnly.forEach(({description, psbt}) => {
  return test(`BIP 373 one signer signs all: ${description}`, () => {
    [mainnetKeys, testnetKeys].forEach((signingKeys, i) => {
      const signed = signPsbt({
        psbt,
        network: !i ? network : 'testnet',
        signing_keys: signingKeys,
      });

      equal(finalSignature(signed.psbt).length, 128, 'Input is signed');
      equal(isSpendable(signed.psbt), true, 'Input is spendable');

      return;
    });

    return;
  });
});

// A caller that keeps secret nonces signs with its own MuSig2 code, using
// only the public methods musig2Sessions and updatePsbt with the PSBT
const sessionsOf = (psbt, participantKey) => {
  return musig2Sessions({psbt}).sessions.filter(session => {
    return session.participant_keys.includes(participantKey);
  });
};

// The fields of a session that a caller adds with updatePsbt
const fieldsOf = (session, participantKey) => ({
  aggregate_key: session.aggregate_key,
  leaf_hash: session.leaf_hash,
  participant_key: participantKey,
  vin: session.vin,
});

// A caller makes a nonce and keeps its secret nonce
const callerNonce = (psbt, i) => {
  const participantKey = keys[i];
  const secrets = [];

  const sessions = sessionsOf(psbt, participantKey);

  const {psbt: updated} = updatePsbt({
    psbt,
    musig2_public_nonces: sessions.map(session => {
      const nonce = generateNonce({
        aggregate_key: hexAsBuffer(session.public_key),
        message: hexAsBuffer(session.message),
        private_key: privateKeys[i],
        public_key: hexAsBuffer(participantKey),
        random: randomBytes(32),
      });

      secrets.push(nonce.secret_nonce);

      return {
        ...fieldsOf(session, participantKey),
        public_nonce: bufferAsHex(nonce.public_nonce),
      };
    }),
  });

  return {secrets, psbt: updated};
};

// A caller signs with its secret nonce once every nonce is known
const callerSign = (psbt, i, secrets) => {
  const participantKey = keys[i];

  const sessions = sessionsOf(psbt, participantKey);

  return updatePsbt({
    psbt,
    musig2_partial_signatures: sessions.map((session, j) => {
      // The nonces are aggregated in the order of the participants
      const nonces = session.participant_keys.map(key => {
        const {public_nonce} = session.public_nonces.find(n => {
          return n.participant_key === key;
        });

        return hexAsBuffer(public_nonce);
      });

      const {partial_signature} = partialSign({
        aggregate_nonce: aggregateNonces({public_nonces: nonces})
          .aggregate_nonce,
        message: hexAsBuffer(session.message),
        private_key: privateKeys[i],
        public_keys: session.participant_keys.map(hexAsBuffer),
        secret_nonce: secrets[j],
        tweaks: session.tweaks.map(n => ({
          is_xonly: n.is_xonly,
          tweak: hexAsBuffer(n.tweak),
        })),
      });

      return {
        ...fieldsOf(session, participantKey),
        partial_signature: bufferAsHex(partial_signature),
      };
    }),
  });
};

const sign = (psbt, signers) => signPsbt({
  network,
  psbt,
  signing_keys: signers.map(i => mainnetKeys[i]),
});

// The last participant signs after callers add their nonces
keysOnly.forEach(({description, psbt}) => {
  return test(`BIP 373 signers sign in turn: ${description}`, () => {
    // A signer cannot sign while another participant has no nonce
    equal(sign(psbt, [2]).psbt, psbt, 'Nothing is signed without nonces');

    const first = callerNonce(psbt, 0);

    equal(sign(first.psbt, [2]).psbt, first.psbt, 'Second has no nonce');

    const second = callerNonce(first.psbt, 1);

    // The last participant signs with a deterministic nonce
    const last = sign(second.psbt, [2]);

    const [afterLast] = decodePsbt({psbt: last.psbt}).inputs;

    equal(afterLast.musig2_public_nonces.length, 3, 'Every nonce is known');
    equal(afterLast.musig2_partial_signatures.length, 1, 'Last signed');

    // A signer whose nonce was made elsewhere cannot sign here
    equal(sign(last.psbt, [0]).psbt, last.psbt, 'No secret nonce here');

    const firstSigned = callerSign(last.psbt, 0, first.secrets);

    equal(finalSignature(firstSigned.psbt), undefined, 'Not all signed');

    const secondSigned = callerSign(firstSigned.psbt, 1, second.secrets);

    // A signer aggregates the partial signatures
    const aggregated = sign(secondSigned.psbt, []);

    equal(finalSignature(aggregated.psbt).length, 128, 'Aggregated');
    equal(isSpendable(secondSigned.psbt), true, 'Finalizer aggregates');

    return;
  });
});

// One signer with the rest of the keys signs after a caller's nonce
keysOnly.forEach(({description, psbt}) => {
  return test(`BIP 373 signers sign together: ${description}`, () => {
    const first = callerNonce(psbt, 0);

    // The two other keys sign together, one of them with a derived nonce
    const rest = sign(first.psbt, [1, 2]);

    const [input] = decodePsbt({psbt: rest.psbt}).inputs;

    equal(input.musig2_partial_signatures.length, 2, 'Both keys signed');

    // The caller's PSBT and the signers' PSBT are combined
    const callerSigned = callerSign(rest.psbt, 0, first.secrets);

    const combined = combinePsbts({psbts: [rest.psbt, callerSigned.psbt]});

    equal(isSpendable(combined.psbt), true, 'Finalizer aggregates');

    return;
  });
});

// A signer with Bitcoin Core's nonces cannot sign without its secret nonce
withNonces.forEach(({description, psbt}) => {
  return test(`BIP 373 nonces without secrets: ${description}`, () => {
    const signed = signPsbt({network, psbt, signing_keys: mainnetKeys});

    equal(signed.psbt, psbt, 'Nothing is signed without secret nonces');

    // The last signer can sign once its nonce is removed
    const withoutLast = withoutPairs({
      psbt,
      inputs: ({type}) => type[0] === 0x1b &&
        type.subarray(1, 34).equals(hexAsBuffer(keys[2])),
      outputs: never,
    });

    const last = signPsbt({
      network,
      psbt: withoutLast,
      signing_keys: [mainnetKeys[2]],
    });

    const [input] = decodePsbt({psbt: last.psbt}).inputs;

    equal(input.musig2_public_nonces.length, 3, 'Last signer added a nonce');
    equal(input.musig2_partial_signatures.length, 1, 'Last signer signed');

    return;
  });
});

// A final input keeps its final scripts, whatever MuSig2 fields it has
signedSpends.forEach(({description, psbt}) => {
  return test(`BIP 373 final input is kept: ${description}`, () => {
    const {psbt: finalized} = finalizePsbt({psbt});

    const [input] = decodePsbt({psbt}).inputs;

    // MuSig2 partial signatures are added back to the final input
    const withPartials = updatePsbt({
      musig2_partial_signatures: input.musig2_partial_signatures.map(n => ({
        ...n,
        vin: 0,
      })),
      psbt: finalized,
    });

    const {psbt: again} = finalizePsbt({psbt: withPartials.psbt});

    const [final] = decodePsbt({psbt: again}).inputs;

    equal(
      final.final_scriptwitness,
      decodePsbt({psbt: finalized}).inputs[0].final_scriptwitness,
      'Final witness is kept'
    );

    return;
  });
});
