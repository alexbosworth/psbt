const finalizeInputPairs = require('./finalize_input_pairs');
const hash160 = require('./hash160');
const inputSighashType = require('./input_sighash_type');
const inputSpend = require('./input_spend');
const inputSpentOutput = require('./input_spent_output');
const isNestedWitnessSpend = require('./is_nested_witness_spend');
const isValidFinalSpend = require('./is_valid_final_spend');
const isValidInputSignature = require('./is_valid_input_signature');
const isValidTaprootSpend = require('./is_valid_taproot_spend');
const leafScriptWitness = require('./leaf_script_witness');
const leafSigningKeys = require('./leaf_signing_keys');
const matchedMultisigSignatures = require('./matched_multisig_signatures');
const matchingDerivations = require('./matching_derivations');
const paidKeySignatures = require('./paid_key_signatures');
const paidLeafScripts = require('./paid_leaf_scripts');
const paidScripts = require('./paid_scripts');
const preimageHash = require('./preimage_hash');
const scriptSigningKeys = require('./script_signing_keys');
const signedSpend = require('./signed_spend');
const signedTaprootSpend = require('./signed_taproot_spend');
const signsEveryAmount = require('./signs_every_amount');
const spentOutputs = require('./spent_outputs');
const taprootInputFields = require('./taproot_input_fields');
const taprootKeyOrigins = require('./taproot_key_origins');
const taprootSignature = require('./taproot_signature');
const taprootSigningKey = require('./taproot_signing_key');

module.exports = {
  finalizeInputPairs,
  hash160,
  inputSighashType,
  inputSpend,
  inputSpentOutput,
  isNestedWitnessSpend,
  isValidFinalSpend,
  isValidInputSignature,
  isValidTaprootSpend,
  leafScriptWitness,
  leafSigningKeys,
  matchedMultisigSignatures,
  matchingDerivations,
  paidKeySignatures,
  paidLeafScripts,
  paidScripts,
  preimageHash,
  scriptSigningKeys,
  signedSpend,
  signedTaprootSpend,
  signsEveryAmount,
  spentOutputs,
  taprootInputFields,
  taprootKeyOrigins,
  taprootSignature,
  taprootSigningKey,
};
