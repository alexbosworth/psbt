const leafScriptWitness = require('./leaf_script_witness');
const {isValidSchnorrSignature} = require('./../signatures');
const {maxStackElementByteLength} = require('./../script/constants');
const {maxStackElementsCount} = require('./../script/constants');
const {maxTaprootTreeDepth} = require('./../psbts/constants');
const {isFailingScript} = require('./../script');
const {isTrueElement} = require('./../script');
const preimageHash = require('./preimage_hash');
const {pushOnlyStack} = require('./../script');
const {scanTapscript} = require('./../script');
const signedTaprootSpend = require('./signed_taproot_spend');
const {tapSigHashTypes} = require('./../psbts/constants');
const {taprootAnnexTag} = require('./../psbts/constants');
const {taprootCommitment} = require('./../utxos');
const {taprootLeafCommitment} = require('./../utxos');
const {taprootSighashType} = require('./../signatures');
const {taprootSignatureHash} = require('./../sighash');
const {tapscriptFragments} = require('./../script');
const {tapscriptLeafVersion} = require('./../psbts/constants');
const types = require('./../psbts/types');

const bufferAsHex = buffer => buffer.toString('hex');
const hashByteLength = 32;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const keySpendStackLength = 1;
const leafElementsCount = 2;
const minControlBlockByteLength = 33;
const preimageTypes = Object.keys(types.preimage_hash_functions);
const signatureByteLength = 64;
const unknownOutputs = 'ExpectedSpentOutputsOfInputsToHashTaprootSignature';

/** Determine if a final witness is a valid spend of a taproot output

  A key spend is checked, as is a spend of a leaf script that is the miniscript
  and_v of keys, k of n keys, timelocks and hashlocks. A leaf script has to be
  in the script tree of the output, and a tapscript cannot start with more than
  1000 stack elements or an element over 520 bytes, or have a push that runs
  past its end, a push of more than 520 bytes, OP_VERIF, OP_VERNOTIF or
  unbalanced conditionals. A miniscript of these fragments cannot run over 1000
  stack elements either. A tapscript that only pushes data is run, and it has
  to end with exactly one element, which is true.

  A spend that cannot be checked is taken to be valid: one with an annex, a
  tapscript with OP_SUCCESSx, which succeeds as BIP 342 says, another leaf
  script, or a signature of every input when an input's spent output is
  unknown. Other leaf scripts are not run, so their stack is only checked as
  it starts.

  {
    hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    output_key: <Taproot Output X Only Public Key Hex String>
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    spent: {
      script: <Spent Output Script Hex String>
      tokens: <Spent Output Tokens Number>
    }
    vin: <Input Index Number>
    witness: [<Witness Stack Element Buffer Object>]
  }

  @returns
  <Final Witness Is Valid Bool>
*/
module.exports = ({hashes, output_key, parts, spent, vin, witness}) => {
  // A signature is 64 bytes, or 65 bytes with a sighash type that is defined
  const isSignature = signature => {
    const {hash_type} = taprootSighashType({signature});

    if (signature.length === signatureByteLength) {
      return true;
    }

    const hasSigHash = signature.length === signatureByteLength + 1;

    return hasSigHash && tapSigHashTypes.includes(hash_type);
  };

  // A check that needs spent outputs that are not known cannot be made
  const checked = check => {
    try {
      return check();
    } catch (err) {
      return err.message === unknownOutputs;
    }
  };

  // A taproot output is not spent with an empty witness
  if (!witness.length) {
    return false;
  }

  const [signature] = witness;
  const last = witness.at(-1);

  const hasAnnex = !!last.length && last[0] === taprootAnnexTag;

  // Exit early when there is an annex, which signatures would commit to
  if (witness.length > keySpendStackLength && hasAnnex) {
    return true;
  }

  // A key spend is a signature of the output key
  if (witness.length === keySpendStackLength) {
    return isSignature(signature) && checked(() => {
      const {hash_type} = taprootSighashType({signature});

      const {hash} = taprootSignatureHash({
        hashes,
        parts,
        spent,
        vin,
        sighash: hash_type,
      });

      return isValidSchnorrSignature({
        hash,
        signature,
        public_key: hexAsBuffer(output_key),
      });
    });
  }

  const pathByteLength = last.length - minControlBlockByteLength;
  const script = bufferAsHex(witness.at(-leafElementsCount));

  const isPath = pathByteLength >= 0 && !(pathByteLength % hashByteLength);

  // A control block is a version, an internal key and a path of hashes
  if (!isPath || pathByteLength / hashByteLength > maxTaprootTreeDepth) {
    return false;
  }

  const controlBlock = bufferAsHex(last);

  const leaf = taprootLeafCommitment({script, control_block: controlBlock});

  const tweaked = taprootCommitment({
    internal_key: leaf.internal_key,
    merkle_root: leaf.merkle_root,
  });

  // The leaf script has to be in the script tree of the output key
  if (tweaked.output_key !== output_key || tweaked.parity !== leaf.parity) {
    return false;
  }

  const isTapscript = leaf.version === tapscriptLeafVersion;
  const stackLength = witness.length - leafElementsCount;

  const scan = scanTapscript({script});

  // Exit early when an OP_SUCCESSx opcode makes the tapscript succeed
  if (isTapscript && scan.is_success) {
    return true;
  }

  // A tapscript with a push that runs past its end fails
  if (isTapscript && !scan.is_decodable) {
    return false;
  }

  // A tapscript fails with an oversized push, OP_VERIF or unbalanced OP_IFs
  if (isTapscript && isFailingScript({script, is_tapscript: true})) {
    return false;
  }

  // A tapscript fails with more than 1000 elements on its starting stack
  if (isTapscript && stackLength > maxStackElementsCount) {
    return false;
  }

  const stack = witness.slice(0, stackLength);

  const isOversized = !!stack.find(n => n.length > maxStackElementByteLength);

  // A tapscript fails with an element over 520 bytes on its starting stack
  if (isTapscript && isOversized) {
    return false;
  }

  const {fragments, is_over_stack_limit} = tapscriptFragments({script});

  // A miniscript that runs over 1000 stack elements can never be spent
  if (isTapscript && is_over_stack_limit) {
    return false;
  }

  const ran = !isTapscript ? {} : pushOnlyStack({script, stack});

  // A tapscript that only pushes data fails when it breaks a limit
  if (!!ran.is_failed) {
    return false;
  }

  // A tapscript that only pushes data ends with exactly one true element
  if (!!ran.stack) {
    const [element] = ran.stack;

    return ran.stack.length === 1 && isTrueElement({element});
  }

  // Exit early when the leaf script is not a script that can be checked
  if (!isTapscript || !fragments) {
    return true;
  }

  return checked(() => {
    const preimages = new Map();
    const signed = signedTaprootSpend({stack: witness});

    const signatures = signed.script_signatures.map(n => {
      return {...n, signature: hexAsBuffer(n.signature)};
    });

    // Signatures have a size and sighash type that Bitcoin allows
    if (!!signatures.find(n => !isSignature(n.signature))) {
      return false;
    }

    // Each preimage has to hash to the hash of its hashlock
    const hasWrongPreimage = !!signed.preimages.find(n => {
      const preimage = hexAsBuffer(n.preimage);

      const type = preimageTypes.find(code => {
        return types.preimage_hash_functions[code] === n.hash_function;
      });

      preimages.set(`${n.hash_function}:${n.hash}`, preimage);

      return bufferAsHex(preimageHash({preimage, type}).hash) !== n.hash;
    });

    if (hasWrongPreimage) {
      return false;
    }

    // The valid elements of the witness make the same witness again
    const made = leafScriptWitness({
      hashes,
      output_key,
      parts,
      preimages,
      signatures,
      spent,
      vin,
      leaf_scripts: [{
        script,
        control_block: controlBlock,
        version: leaf.version,
      }],
    });

    const isSameSize = made.witness.length === witness.length;

    return isSameSize && !made.witness.find((n, i) => !n.equals(witness[i]));
  });
};
