const {defaultMaxFeeRate} = require('./../psbts/constants');

const isFeeRate = n => typeof n === 'number' && n >= 0;
const {isFinite} = Number;
const tokensOf = n => n.reduce((sum, item) => sum + item.tokens, 0);

/** Check that the fee of a transaction is within a maximum fee rate

  A given maximum fee rate needs the full previous transaction of each input
  to prove the amount that it spends, unless a taproot signature commits to
  every amount. A maximum fee rate of Infinity does not limit the fee.

  {
    inputs: [{
      [non_witness_utxo]: <Non-Witness UTXO Transaction Hex String>
    }]
    [is_amounts_signed]: <Valid Signature Commits to Every Amount Bool>
    [max_fee_tokens_per_vbyte]: <Maximum Fee Tokens Per Virtual Byte Number>
    outputs: [{
      tokens: <Output Tokens Number>
    }]
    spent: [{
      [script]: <Spent Output Script Hex String>
      [tokens]: <Spent Output Tokens Number>
    }]
    vsize: <Transaction Virtual Size Number>
  }

  @throws
  <ExpectedFeeRateWithinMaxFeeRate Error>
  <ExpectedFullPreviousTransactionsToCheckMaxFeeRate Error>
  <ExpectedNonNegativeMaxFeeRate Error>
  <ExpectedSpentTokensToCoverOutputTokens Error>
  <ExpectedUtxoOfEveryInputToCheckMaxFeeRate Error>
*/
module.exports = args => {
  const {inputs, max_fee_tokens_per_vbyte, outputs, spent, vsize} = args;

  const hasMaxFeeRate = max_fee_tokens_per_vbyte !== undefined;

  if (hasMaxFeeRate && !isFeeRate(max_fee_tokens_per_vbyte)) {
    throw new Error('ExpectedNonNegativeMaxFeeRate');
  }

  const maxRate = hasMaxFeeRate ? max_fee_tokens_per_vbyte : defaultMaxFeeRate;

  const isFeeUnknown = !!spent.find(n => n.tokens === undefined);

  // A given maximum fee rate is only checked with the UTXO of every input
  if (isFeeUnknown && hasMaxFeeRate) {
    throw new Error('ExpectedUtxoOfEveryInputToCheckMaxFeeRate');
  }

  // Exit early when the fee is not known, without the UTXO of every input
  if (isFeeUnknown) {
    return;
  }

  const fee = tokensOf(spent) - tokensOf(outputs);

  // The outputs cannot spend more tokens than the inputs spend
  if (fee < 0) {
    throw new Error('ExpectedSpentTokensToCoverOutputTokens');
  }

  // A fee rate far above any real fee rate is most likely a mistake
  if (fee > maxRate * vsize) {
    throw new Error('ExpectedFeeRateWithinMaxFeeRate');
  }

  // A full transaction proves the amount that its input spends
  const isUnproven = !!inputs.find(n => !n.non_witness_utxo);

  // A valid signature of every amount also proves the amounts
  const isProven = !isUnproven || !!args.is_amounts_signed;

  const isCapped = hasMaxFeeRate && isFinite(max_fee_tokens_per_vbyte);

  // A given maximum fee rate is only checked with proven input amounts
  if (isCapped && !isProven) {
    throw new Error('ExpectedFullPreviousTransactionsToCheckMaxFeeRate');
  }

  return;
};
