const checkNonWitnessUtxo = require('./check_non_witness_utxo');
const checkWitnessUtxo = require('./check_witness_utxo');
const isP2shScript = require('./is_p2sh_script');
const isWitnessProgram = require('./is_witness_program');
const taprootCommitment = require('./taproot_commitment');
const taprootLeafCommitment = require('./taproot_leaf_commitment');
const taprootLeafHash = require('./taproot_leaf_hash');
const taprootOutputKey = require('./taproot_output_key');
const witnessProgram = require('./witness_program');

module.exports = {
  checkNonWitnessUtxo,
  checkWitnessUtxo,
  isP2shScript,
  isWitnessProgram,
  taprootCommitment,
  taprootLeafCommitment,
  taprootLeafHash,
  taprootOutputKey,
  witnessProgram,
};
