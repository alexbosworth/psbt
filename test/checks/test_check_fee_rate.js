const {equal} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const checkFeeRate = require('./../../checks/check_fee_rate');

const fullTx = {non_witness_utxo: '00'};
const p2tr = `5120${'11'.repeat(32)}`;
const p2wpkh = `0014${'22'.repeat(20)}`;

// Test scenarios
const tests = {
  a_fee_within_the_default_maximum_fee_rate_is_accepted: {
    args: {
      inputs: [fullTx],
      outputs: [
        {
          tokens: 900,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
      ],
      vsize: 100,
    },
    msg: 'A fee within the default maximum fee rate is accepted',
  },
  a_fee_at_a_given_maximum_fee_rate_is_accepted: {
    args: {
      inputs: [fullTx, fullTx],
      max_fee_tokens_per_vbyte: 1,
      outputs: [
        {
          tokens: 900,
        },
      ],
      spent: [
        {
          tokens: 600,
        },
        {
          tokens: 400,
        },
      ],
      vsize: 100,
    },
    msg: 'A fee at a given maximum fee rate is accepted',
  },
  a_fee_over_a_given_maximum_fee_rate_is_rejected: {
    args: {
      inputs: [fullTx],
      max_fee_tokens_per_vbyte: 1,
      outputs: [
        {
          tokens: 899,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
      ],
      vsize: 100,
    },
    err: 'ExpectedFeeRateWithinMaxFeeRate',
    msg: 'A fee over a given maximum fee rate is rejected',
  },
  a_fee_over_the_default_maximum_fee_rate_is_rejected: {
    args: {
      inputs: [fullTx],
      outputs: [
        {
          tokens: 0,
        },
      ],
      spent: [
        {
          tokens: 2500001,
        },
      ],
      vsize: 100,
    },
    err: 'ExpectedFeeRateWithinMaxFeeRate',
    msg: 'A fee over the default maximum fee rate is rejected',
  },
  outputs_that_spend_more_than_the_inputs_are_rejected: {
    args: {
      inputs: [fullTx],
      outputs: [
        {
          tokens: 1001,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
      ],
      vsize: 100,
    },
    err: 'ExpectedSpentTokensToCoverOutputTokens',
    msg: 'Outputs that spend more than the inputs spend are rejected',
  },
  an_unknown_fee_is_not_checked: {
    args: {
      inputs: [fullTx, fullTx],
      outputs: [
        {
          tokens: 5000,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
        {},
      ],
      vsize: 100,
    },
    msg: 'A fee is not checked without the output that every input spends',
  },
  a_given_maximum_fee_rate_needs_every_spent_output: {
    args: {
      inputs: [fullTx, fullTx],
      max_fee_tokens_per_vbyte: 1,
      outputs: [
        {
          tokens: 900,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
        {},
      ],
      vsize: 100,
    },
    err: 'ExpectedUtxoOfEveryInputToCheckMaxFeeRate',
    msg: 'A given maximum fee rate needs the output that every input spends',
  },
  a_negative_maximum_fee_rate_is_rejected: {
    args: {
      inputs: [fullTx],
      max_fee_tokens_per_vbyte: -1,
      outputs: [
        {
          tokens: 900,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
      ],
      vsize: 100,
    },
    err: 'ExpectedNonNegativeMaxFeeRate',
    msg: 'A maximum fee rate cannot be negative',
  },
  a_maximum_fee_rate_that_is_not_a_number_is_rejected: {
    args: {
      inputs: [fullTx],
      max_fee_tokens_per_vbyte: '1',
      outputs: [
        {
          tokens: 900,
        },
      ],
      spent: [
        {
          tokens: 1000,
        },
      ],
      vsize: 100,
    },
    err: 'ExpectedNonNegativeMaxFeeRate',
    msg: 'A maximum fee rate has to be a number',
  },
  a_given_maximum_fee_rate_needs_full_previous_transactions: {
    args: {
      inputs: [fullTx, {}],
      max_fee_tokens_per_vbyte: 1,
      outputs: [{tokens: 900}],
      spent: [{tokens: 600}, {script: p2wpkh, tokens: 400}],
      vsize: 100,
    },
    err: 'ExpectedFullPreviousTransactionsToCheckMaxFeeRate',
    msg: 'A given maximum fee rate needs full transactions of v0 inputs',
  },
  a_given_maximum_fee_rate_needs_full_taproot_transactions: {
    args: {
      inputs: [fullTx, {}],
      max_fee_tokens_per_vbyte: 1,
      outputs: [{tokens: 900}],
      spent: [{tokens: 600}, {script: p2tr, tokens: 400}],
      vsize: 100,
    },
    err: 'ExpectedFullPreviousTransactionsToCheckMaxFeeRate',
    msg: 'A given maximum fee rate needs full transactions of taproot inputs',
  },
  a_signature_of_every_amount_proves_witness_utxos: {
    args: {
      inputs: [{}, {}],
      is_amounts_signed: true,
      max_fee_tokens_per_vbyte: 1,
      outputs: [{tokens: 900}],
      spent: [{script: p2wpkh, tokens: 600}, {script: p2tr, tokens: 400}],
      vsize: 100,
    },
    msg: 'A signature of every amount proves the amounts of witness UTXOs',
  },
  an_infinite_maximum_fee_rate_takes_witness_utxos: {
    args: {
      inputs: [{}],
      max_fee_tokens_per_vbyte: Infinity,
      outputs: [{tokens: 0}],
      spent: [{script: p2wpkh, tokens: 1000}],
      vsize: 100,
    },
    msg: 'A maximum fee rate of Infinity takes the witness UTXO of v0 inputs',
  },
  the_default_maximum_fee_rate_takes_witness_utxos: {
    args: {
      inputs: [{}],
      outputs: [{tokens: 900}],
      spent: [{script: p2wpkh, tokens: 1000}],
      vsize: 100,
    },
    msg: 'The default maximum fee rate takes the witness UTXO of v0 inputs',
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg}) => {
  return test(msg, () => {
    if (!!err) {
      throws(() => checkFeeRate(args), new Error(err), 'Got expected error');

      return;
    }

    equal(checkFeeRate(args), undefined, 'Got no error');

    return;
  });
});
