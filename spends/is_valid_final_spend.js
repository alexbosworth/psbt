const {createHash} = require('node:crypto');

const {p2pkhOutputScript} = require('@alexbosworth/blockchain');
const {scriptAsScriptElements} = require('@alexbosworth/blockchain');
const {OP_16} = require('bitcoin-ops');

const hash160 = require('./hash160');
const {inputSignatureHash} = require('./../sighash');
const {isP2shScript} = require('./../utxos');
const isValidTaprootSpend = require('./is_valid_taproot_spend');
const {isValidSignature} = require('./../signatures');
const {isFailingScript} = require('./../script');
const {isTrueElement} = require('./../script');
const {isWitnessProgram} = require('./../utxos');
const matchedMultisigSignatures = require('./matched_multisig_signatures');
const {maxStackElementByteLength} = require('./../script/constants');
const {maxStackElementsCount} = require('./../script/constants');
const {p2pkhHashByteLength} = require('./../utxos/constants');
const {p2wshHashByteLength} = require('./../utxos/constants');
const {pushData} = require('./../script');
const {pushedData} = require('./../script');
const {pushOnlyStack} = require('./../script');
const {scriptTemplate} = require('./../script');
const {taprootWitnessVersion} = require('./../utxos/constants');
const {witnessProgram} = require('./../utxos');
const {witnessVersionZero} = require('./../utxos/constants');
const {xOnlyKeyByteLength} = require('./../psbts/constants');

const bufferAsHex = buffer => buffer.toString('hex');
const emptyElement = Buffer.alloc(0);
const hashEnd = 22;
const hashStart = 2;
const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const {isBuffer} = Buffer;
const isOversized = n => isBuffer(n) && n.length > maxStackElementByteLength;
const isPush = n => isBuffer(n) || n <= OP_16;
const keyHashStackLength = 2;
const p2shHashPushesCount = 1;
const pushedBy = element => pushedData({element}).data;
const sha256 = data => createHash('sha256').update(data).digest();

/** Determine if the final scripts of an input validly spend its output

  Final scripts are checked when they spend an output that pays to a public
  key, to a public key hash or to a multisig, directly or through a redeem
  or witness script, or a taproot output with a key spend or with a leaf
  script that is a miniscript of keys, k of n keys, timelocks and hashlocks.
  A redeem script, witness script or leaf script has to be the script that
  the output pays to.

  ECDSA signatures are checked as nodes relay them, with a low s value.

  A scriptSig, and the script that it or a witness spends, fails when it is
  over 10,000 bytes, does not decode, pushes more than 520 bytes, has more than
  201 opcodes that are not pushes, has a disabled opcode, OP_VERIF or
  OP_VERNOTIF, or has unbalanced conditionals. A scriptSig is checked this way
  even when the output that it spends is not known. A P2SH scriptSig can only
  push, and the elements that it pushes are read as the data that they push. A
  P2WSH witness can only have elements of up to 520 bytes before its witness
  script.

  A script that only pushes data is run on the stack that it starts with. A
  legacy script has to end with a true element on top, and a witness script
  with exactly one element, which is true.

  Final scripts that cannot be checked are taken to be valid: those of
  another kind of script, or of an input without a known spent output.

  {
    hashes: {
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    parts: {
      locktime: <Serialized Lock Time Buffer Object>
      outpoints: [<Serialized Spent Outpoint Buffer Object>]
      outputs: [<Serialized Output Buffer Object>]
      sequences: [<Serialized Input Sequence Buffer Object>]
      version: <Serialized Version Buffer Object>
    }
    [script_sig]: <Final ScriptSig Hex String>
    spent: {
      [script]: <Spent Output Script Hex String>
      [tokens]: <Spent Output Tokens Number>
    }
    taproot_hashes: {
      [amounts]: <Hash of All Spent Output Amounts Buffer Object>
      outputs: <Hash of All Outputs Buffer Object>
      prevouts: <Hash of All Spent Outpoints Buffer Object>
      [scripts]: <Hash of All Spent Output Scripts Buffer Object>
      sequences: <Hash of All Input Sequences Buffer Object>
    }
    vin: <Input Index Number>
    witness: [<Final Script Witness Stack Element Buffer Object>]
  }

  @returns
  <Final Scripts Are Valid Bool>
*/
module.exports = args => {
  const {hashes, parts, spent, vin, witness} = args;

  const scriptSig = hexAsBuffer(args.script_sig || '');

  // A scriptSig that always fails fails whatever output it spends
  if (isFailingScript({script: args.script_sig || ''})) {
    return false;
  }

  const decoded = scriptAsScriptElements({script: args.script_sig || ''});

  // Exit early when there is no known spent output to check against
  if (spent.script === undefined) {
    return true;
  }

  const {elements} = decoded;
  const output = hexAsBuffer(spent.script);

  // The elements of a stack satisfy a script that pays to keys
  const isSatisfied = ({is_witness, script, stack}) => {
    const template = scriptTemplate({script});

    const isSignedBy = (signature, publicKey) => {
      // A signature that cannot be hashed or decoded is not a signature
      try {
        const {hash} = inputSignatureHash({
          hashes,
          is_witness,
          parts,
          script,
          vin,
          sighash: signature.at(-1),
          tokens: spent.tokens,
        });

        return isValidSignature({hash, signature, public_key: publicKey});
      } catch (err) {
        return false;
      }
    };

    // A script that always fails is not satisfied by any stack
    if (isFailingScript({script})) {
      return false;
    }

    const isTemplate = !!template.key || !!template.hash || !!template.keys;

    // A script that only pushes data is run on the stack that it starts with
    if (!isTemplate) {
      const start = stack.map(pushedBy);

      // Exit early when the stack is made by opcodes that are not pushes
      if (start.includes(undefined)) {
        return true;
      }

      const ran = pushOnlyStack({script, stack: start});

      // A script that does not decode or that breaks a limit fails
      if (!!ran.is_failed) {
        return false;
      }

      // Exit early when the script does more than push and so is not run
      if (!ran.stack) {
        return true;
      }

      const top = ran.stack.at(-1);

      const isTrueTop = !!top && isTrueElement({element: top});

      // A witness script ends with exactly one element, which is true
      if (!!is_witness) {
        return ran.stack.length === 1 && isTrueTop;
      }

      // A legacy script ends with a true element on top of the stack
      return isTrueTop;
    }

    // An empty element can be pushed as the number zero
    const pushed = stack.map(n => n === 0 ? emptyElement : n);

    // A script that pays to keys is only satisfied with pushed data
    if (!!pushed.find(n => !isBuffer(n))) {
      return false;
    }

    const [signature, publicKey] = pushed;

    // A script that pays to a public key takes a signature of that key
    if (!!template.key) {
      return pushed.length === 1 && isSignedBy(signature, template.key);
    }

    // A script that pays to a public key hash takes a signature and its key
    if (!!template.hash) {
      const isKeyHashStack = pushed.length === keyHashStackLength;

      // Exit early when the stack is not a signature and a public key
      if (!isKeyHashStack || !publicKey.length) {
        return false;
      }

      const isPaidKey = hash160({data: publicKey}).equals(template.hash);

      return isPaidKey && isSignedBy(signature, publicKey);
    }

    const [extra, ...signatures] = pushed;

    // A multisig takes an empty element and then the required signatures
    if (!extra || !!extra.length) {
      return false;
    }

    if (signatures.length !== template.required) {
      return false;
    }

    // Signatures are for keys of the multisig in the order of the keys
    try {
      matchedMultisigSignatures({
        hashes,
        is_witness,
        parts,
        script,
        vin,
        signatures: signatures.map(bufferAsHex),
        tokens: spent.tokens,
      });

      return true;
    } catch (err) {
      return false;
    }
  };

  const isP2sh = isP2shScript({script: output});

  // A P2SH output is spent with a scriptSig that only pushes
  if (isP2sh && !!elements.find(n => !isPush(n))) {
    return false;
  }

  // The elements that a P2SH scriptSig pushes, whichever way it pushes them
  const pushed = isP2sh ? elements.map(pushedBy) : elements;

  // A P2SH scriptSig with OP_RESERVED fails when the opcode runs
  if (isP2sh && pushed.includes(undefined)) {
    return false;
  }

  const redeem = pushed.at(-1);

  // Checking the redeem script hash pushes the hash on top of the scriptSig
  if (isP2sh && pushed.length + p2shHashPushesCount > maxStackElementsCount) {
    return false;
  }

  // A P2SH output is spent with a push of the redeem script that it pays to
  if (isP2sh && !isBuffer(redeem)) {
    return false;
  }

  const paidHash = output.subarray(hashStart, hashEnd);

  if (isP2sh && !hash160({data: redeem}).equals(paidHash)) {
    return false;
  }

  const isNested = isP2sh && isWitnessProgram({script: redeem});

  // A witness program nested in P2SH is pushed alone in the scriptSig
  if (isNested && !scriptSig.equals(pushData({data: redeem}))) {
    return false;
  }

  const isNative = isWitnessProgram({script: output});

  // A witness program output is spent with an empty scriptSig
  if (isNative && !!scriptSig.length) {
    return false;
  }

  // A script that is not a witness program is satisfied by the scriptSig
  if (!isNested && !isNative) {
    const paid = isP2sh ? redeem : output;

    // Only a witness program is spent with a witness
    if (!!witness.length) {
      return false;
    }

    return isSatisfied({
      script: bufferAsHex(paid),
      stack: isP2sh ? pushed.slice(0, -1) : elements,
    });
  }

  const {program, version} = witnessProgram({
    script: isNested ? redeem : output,
  });

  const isVersionOne = version === taprootWitnessVersion;

  // A taproot output is spent with a key spend or with a leaf script
  if (isNative && isVersionOne && program.length === xOnlyKeyByteLength) {
    return isValidTaprootSpend({
      parts,
      spent,
      vin,
      witness,
      hashes: args.taproot_hashes,
      output_key: bufferAsHex(program),
    });
  }

  // Exit early when the witness program is not one that can be checked
  if (version !== witnessVersionZero) {
    return true;
  }

  // A key hash program is satisfied like a script paying to the key hash
  if (program.length === p2pkhHashByteLength) {
    const {script} = p2pkhOutputScript({hash: program});

    return isSatisfied({
      is_witness: true,
      script: bufferAsHex(script),
      stack: witness,
    });
  }

  const witnessScript = witness.at(-1);

  // A script hash program is spent with the witness script that it hashes
  if (program.length !== p2wshHashByteLength || !witnessScript) {
    return false;
  }

  if (!sha256(witnessScript).equals(program)) {
    return false;
  }

  // A witness script fails when another element is over 520 bytes
  if (!!witness.slice(0, -1).find(isOversized)) {
    return false;
  }

  return isSatisfied({
    is_witness: true,
    script: bufferAsHex(witnessScript),
    stack: witness.slice(0, -1),
  });
};
