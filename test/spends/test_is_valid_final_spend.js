const {createHash} = require('node:crypto');
const {equal} = require('node:assert').strict;
const test = require('node:test');

const isValidFinalSpend = require('./../../spends/is_valid_final_spend');
const legacyTx = require('./../../transactions/legacy_transaction_components');
const {taprootSharedHashes} = require('./../../sighash');
const {transactionParts} = require('./../../sighash');
const {witnessSharedHashes} = require('./../../sighash');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');
const sha256 = hex => createHash('sha256').update(hexAsBuffer(hex)).digest();
const spendTransaction = '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000';

// A push of data, with OP_PUSHDATA1 or OP_PUSHDATA2 when it is longer
const pushOf = hex => {
  const size = hex.length / 2;

  const length = Buffer.alloc(size > 255 ? 2 : 1);

  length.writeUIntLE(size, 0, length.length);

  const opcode = size <= 75 ? '' : size <= 255 ? '4c' : '4d';

  return `${opcode}${length.toString('hex')}${hex}`;
};

// A script of a length, pushing and dropping 520 bytes at a time, then OP_1
const scriptOfLength = length => {
  const chunk = `${pushOf('00'.repeat(520))}75`;
  const count = Math.floor((length - 1) / (chunk.length / 2));

  const rest = length - 1 - count * chunk.length / 2;

  // The last push and its OP_DROP take up the bytes that are left
  const last = [rest - 2, rest - 3, rest - 4]
    .map(size => `${pushOf('00'.repeat(size))}75`)
    .find(script => script.length / 2 === rest);

  return `${chunk.repeat(count)}${last}51`;
};

// Arguments for a spend of a P2SH output paying to a redeem script
const p2shSpend = ({redeem, start}) => {
  const hash = createHash('ripemd160').update(sha256(redeem)).digest('hex');

  return {
    script_sig: `${start || ''}${pushOf(redeem)}`,
    spent: [{script: `a914${hash}87`, tokens: 100000}],
    transaction: spendTransaction,
    vin: 0,
    witness: [],
  };
};

// Arguments for a spend of a P2WSH output paying to a witness script
const p2wshSpend = ({script, stack}) => ({
  script_sig: '',
  spent: [{script: `0020${sha256(script).toString('hex')}`, tokens: 100000}],
  transaction: spendTransaction,
  vin: 0,
  witness: [...stack, script],
});

// Arguments for a spend of a bare output script
const bareSpend = ({script, script_sig}) => ({
  script_sig,
  spent: [{script, tokens: 100000}],
  transaction: spendTransaction,
  vin: 0,
  witness: [],
});

// Arguments for a spend of an output that is not known
const unknownSpend = ({script_sig}) => ({
  script_sig,
  spent: [{}],
  transaction: spendTransaction,
  vin: 0,
  witness: [],
});

// Test scenarios
const tests = {
  final_scripts_without_a_spent_output_are_not_checked: {
    args: {
      script_sig: '51',
      spent: [
        {},
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'Final scripts are not checked without a known spent output',
    result: true,
  },
  a_key_hash_spend_with_a_valid_signature_is_valid: {
    args: {
      script_sig: '47304402207b5203fce458e63e71e408078f68b840c3d29b90b5fff43ec60401156e03bb4c022034b7d2ee2ddc0a1ebb659b6ac8374d5bacc2443ef745768561c01ea68fedccdc0121024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      spent: [
        {
          script: '76a914ebc0ee0b2ab9e8277a600c251475e22a3241a1c188ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A key hash spend with a valid signature is valid',
    result: true,
  },
  a_key_hash_spend_signed_by_another_key_is_invalid: {
    args: {
      script_sig: '47304402205062d71962766395b1d63326e065e5cb552e4bbe089acf1755d3821055ec767302205eb6ce7e44a6791d63050b26e61bcbe1d9d8f503ca4b42b953fc6d2934030eae0121024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      spent: [
        {
          script: '76a914ebc0ee0b2ab9e8277a600c251475e22a3241a1c188ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A key hash spend with a signature of another key is invalid',
    result: false,
  },
  a_key_hash_spend_with_another_key_is_invalid: {
    args: {
      script_sig: '47304402205062d71962766395b1d63326e065e5cb552e4bbe089acf1755d3821055ec767302205eb6ce7e44a6791d63050b26e61bcbe1d9d8f503ca4b42b953fc6d2934030eae012102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337',
      spent: [
        {
          script: '76a914ebc0ee0b2ab9e8277a600c251475e22a3241a1c188ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A key hash spend with a key that is not paid to is invalid',
    result: false,
  },
  a_key_hash_spend_without_a_key_is_invalid: {
    args: {
      script_sig: '47304402207b5203fce458e63e71e408078f68b840c3d29b90b5fff43ec60401156e03bb4c022034b7d2ee2ddc0a1ebb659b6ac8374d5bacc2443ef745768561c01ea68fedccdc01',
      spent: [
        {
          script: '76a914ebc0ee0b2ab9e8277a600c251475e22a3241a1c188ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A key hash spend without a public key is invalid',
    result: false,
  },
  a_key_hash_spend_with_an_empty_key_is_invalid: {
    args: {
      script_sig: '47304402207b5203fce458e63e71e408078f68b840c3d29b90b5fff43ec60401156e03bb4c022034b7d2ee2ddc0a1ebb659b6ac8374d5bacc2443ef745768561c01ea68fedccdc0100',
      spent: [
        {
          script: '76a914ebc0ee0b2ab9e8277a600c251475e22a3241a1c188ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A key hash spend with an empty public key is invalid',
    result: false,
  },
  a_legacy_spend_with_a_witness_is_invalid: {
    args: {
      script_sig: '47304402207b5203fce458e63e71e408078f68b840c3d29b90b5fff43ec60401156e03bb4c022034b7d2ee2ddc0a1ebb659b6ac8374d5bacc2443ef745768561c01ea68fedccdc0121024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      spent: [
        {
          script: '76a914ebc0ee0b2ab9e8277a600c251475e22a3241a1c188ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '304402207b5203fce458e63e71e408078f68b840c3d29b90b5fff43ec60401156e03bb4c022034b7d2ee2ddc0a1ebb659b6ac8374d5bacc2443ef745768561c01ea68fedccdc01',
      ],
    },
    msg: 'A legacy spend that has a witness is invalid',
    result: false,
  },
  a_public_key_spend_with_a_valid_signature_is_valid: {
    args: {
      script_sig: '473044022023760c087464c1cdf8852e956bd0794ea7e7d3692d4c14d555db27aae23b8d60022037e5ec442bc0f9062c2ac5eca2a8100a0d3808a58524f16c994d84dafff2006a01',
      spent: [
        {
          script: '21024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A public key spend with a valid signature is valid',
    result: true,
  },
  a_public_key_spend_with_an_undecodable_signature_is_invalid: {
    args: {
      script_sig: '023030',
      spent: [
        {
          script: '21024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A public key spend with an undecodable signature is invalid',
    result: false,
  },
  a_public_key_spend_with_an_empty_signature_is_invalid: {
    args: {
      script_sig: '00',
      spent: [
        {
          script: '21024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A public key spend with an empty signature is invalid',
    result: false,
  },
  a_public_key_spend_with_extra_elements_is_invalid: {
    args: {
      script_sig: '473044022023760c087464c1cdf8852e956bd0794ea7e7d3692d4c14d555db27aae23b8d60022037e5ec442bc0f9062c2ac5eca2a8100a0d3808a58524f16c994d84dafff2006a01473044022023760c087464c1cdf8852e956bd0794ea7e7d3692d4c14d555db27aae23b8d60022037e5ec442bc0f9062c2ac5eca2a8100a0d3808a58524f16c994d84dafff2006a01',
      spent: [
        {
          script: '21024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A public key spend with more than a signature is invalid',
    result: false,
  },
  a_public_key_spend_with_an_opcode_is_invalid: {
    args: {
      script_sig: '51',
      spent: [
        {
          script: '21024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A script that pays to keys is only satisfied with pushed data',
    result: false,
  },
  a_scriptsig_that_cannot_be_decoded_is_invalid: {
    args: {
      script_sig: '4c',
      spent: [
        {
          script: '21024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A scriptSig that cannot be decoded does not spend a public key',
    result: false,
  },
  a_script_that_pays_to_no_keys_is_not_checked: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '51',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A script that does not pay to keys is not checked',
    result: true,
  },
  a_multisig_spend_with_valid_signatures_is_valid: {
    args: {
      script_sig: '00473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef10466218520147304402201f471c353f295b143691176aee9c95d8dd5e6ffe9d16c8eb3eec3368a3d05ae5022034b9472830b104ee7b6d64b994314dc35663d1dff31b5cf93a8989f3373a91e701',
      spent: [
        {
          script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A multisig spend with signatures in the order of its keys is valid',
    result: true,
  },
  a_multisig_spend_with_signatures_out_of_order_is_invalid: {
    args: {
      script_sig: '0047304402202c71fb519e47c61b2ece4dce5fafe60aa12fcc2743eb4047bf4cd897801e785002202a7267ca3b8c1c7bc4e8b8753c0a6e72846943ac6e46bdecfd78952824c6256001473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef104662185201',
      spent: [
        {
          script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A multisig spend with signatures out of order is invalid',
    result: false,
  },
  a_multisig_spend_with_an_invalid_signature_is_invalid: {
    args: {
      script_sig: '00473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef10466218520147304402200c74960197be27e87c37f6422c14fbd6ebfd78dd2e6bbafac2993e8bd3dc71c5022037c6d28285d682a0e4b827aaf4a151655208c1b07109c3ec85eff674959d246d01',
      spent: [
        {
          script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A multisig spend with a signature of no key is invalid',
    result: false,
  },
  a_multisig_spend_with_too_few_signatures_is_invalid: {
    args: {
      script_sig: '00473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef104662185201',
      spent: [
        {
          script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A multisig spend without the required signatures is invalid',
    result: false,
  },
  a_multisig_spend_without_an_empty_first_element_is_invalid: {
    args: {
      script_sig: '473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef104662185201473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef10466218520147304402202c71fb519e47c61b2ece4dce5fafe60aa12fcc2743eb4047bf4cd897801e785002202a7267ca3b8c1c7bc4e8b8753c0a6e72846943ac6e46bdecfd78952824c6256001',
      spent: [
        {
          script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A multisig spend whose first element is not empty is invalid',
    result: false,
  },
  a_multisig_spend_with_no_elements_is_invalid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A multisig spend without any elements is invalid',
    result: false,
  },
  a_script_hash_spend_with_valid_signatures_is_valid: {
    args: {
      script_sig: '00473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef10466218520147304402202c71fb519e47c61b2ece4dce5fafe60aa12fcc2743eb4047bf4cd897801e785002202a7267ca3b8c1c7bc4e8b8753c0a6e72846943ac6e46bdecfd78952824c62560014c695221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
      spent: [
        {
          script: 'a914d8c09a955f8761b067016f911ccbabdcd4b0853587',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A script hash spend of a multisig with valid signatures is valid',
    result: true,
  },
  a_script_hash_spend_of_another_script_is_invalid: {
    args: {
      script_sig: '00473044022034fc885ba495a68e65bb115dffffe5c79aef833b515223f7b52db5ea3898ee3702200b8509ef752e8bc6345d1dba0ed7600fe3527afd08c56a54a049ef10466218520147304402202c71fb519e47c61b2ece4dce5fafe60aa12fcc2743eb4047bf4cd897801e785002202a7267ca3b8c1c7bc4e8b8753c0a6e72846943ac6e46bdecfd78952824c62560014c695221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
      spent: [
        {
          script: 'a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A script hash spend with another redeem script is invalid',
    result: false,
  },
  a_script_hash_spend_without_a_redeem_script_is_invalid: {
    args: {
      script_sig: '51',
      spent: [
        {
          script: 'a914d8c09a955f8761b067016f911ccbabdcd4b0853587',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A script hash spend that does not push a redeem script is invalid',
    result: false,
  },
  a_script_hash_spend_of_a_script_paying_no_keys_is_not_checked: {
    args: {
      script_sig: '0151',
      spent: [
        {
          script: 'a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A script hash spend of a script that pays to no keys is not checked',
    result: true,
  },
  a_witness_key_hash_spend_with_a_valid_signature_is_valid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
        '024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      ],
    },
    msg: 'A witness key hash spend with a valid signature is valid',
    result: true,
  },
  a_witness_key_hash_spend_with_an_invalid_signature_is_invalid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '30440220558d8e79df9038898e0e622d57281b7656906de80570c6686e03ded4e0d6cc6c022009503f65c96d3d3c6941c572f555341f002071f95b0f091cf3c4705512067fbd01',
        '024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      ],
    },
    msg: 'A witness key hash spend with an invalid signature is invalid',
    result: false,
  },
  a_witness_spend_with_a_scriptsig_is_invalid: {
    args: {
      script_sig: '51',
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
        '024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      ],
    },
    msg: 'A witness program output is spent with an empty scriptSig',
    result: false,
  },
  a_nested_witness_key_hash_spend_is_valid: {
    args: {
      script_sig: '160014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
      spent: [
        {
          script: 'a914faca08cd78fdda4e6311ce74fbdf5c60522ab44e87',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
        '024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      ],
    },
    msg: 'A nested witness key hash spend with a valid signature is valid',
    result: true,
  },
  a_nested_witness_spend_with_more_in_its_scriptsig_is_invalid: {
    args: {
      script_sig: '00160014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
      spent: [
        {
          script: 'a914faca08cd78fdda4e6311ce74fbdf5c60522ab44e87',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
        '024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      ],
    },
    msg: 'A nested witness program is pushed alone in the scriptSig',
    result: false,
  },
  a_witness_script_spend_with_valid_signatures_is_valid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '00209c1578afa96cc10c6e865e1e14b40d2956f60d54c59b67b12b67a0a2380a145c',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '',
        '3044022009a55127fbbf5483510c3afc4f94316f41aca84f3e6a5ca51ffb9e5c3b958979022013804291d3f715949171b5511a24021b2ba1c41b5f3234aa0a967ebf602eb3c301',
        '304402203e3cc7f262064e6241fc6bdc50d26da046d5b1ecc5f5cdc00de81407fe31e9a102200c40e0d3330ac1b8bf038a5bedf79fddd4d3ecede7f1cd650905c4512ea5dc4c01',
        '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
      ],
    },
    msg: 'A witness script spend of a multisig with valid signatures is valid',
    result: true,
  },
  a_witness_script_spend_of_another_script_is_invalid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '',
        '3044022009a55127fbbf5483510c3afc4f94316f41aca84f3e6a5ca51ffb9e5c3b958979022013804291d3f715949171b5511a24021b2ba1c41b5f3234aa0a967ebf602eb3c301',
        '304402203e3cc7f262064e6241fc6bdc50d26da046d5b1ecc5f5cdc00de81407fe31e9a102200c40e0d3330ac1b8bf038a5bedf79fddd4d3ecede7f1cd650905c4512ea5dc4c01',
        '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
      ],
    },
    msg: 'A witness script spend with another witness script is invalid',
    result: false,
  },
  a_witness_script_spend_without_a_witness_is_invalid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '00209c1578afa96cc10c6e865e1e14b40d2956f60d54c59b67b12b67a0a2380a145c',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [],
    },
    msg: 'A witness script spend without a witness is invalid',
    result: false,
  },
  a_witness_script_paying_no_keys_is_not_checked: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '51',
      ],
    },
    msg: 'A witness script that pays to no keys is not checked',
    result: true,
  },
  a_version_zero_program_of_another_length_is_invalid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '001977777777777777777777777777777777777777777777777777',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '',
      ],
    },
    msg: 'A version 0 program that is not a key or script hash is invalid',
    result: false,
  },
  a_nested_version_one_program_is_not_checked: {
    args: {
      script_sig: '2251207777777777777777777777777777777777777777777777777777777777777777',
      spent: [
        {
          script: 'a9147f4e237e58bfec0236d2fdfca685b8d37ae8f21d87',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '',
      ],
    },
    msg: 'A version 1 program nested in a script hash is not checked',
    result: true,
  },
  a_version_one_program_of_another_length_is_not_checked: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '51147777777777777777777777777777777777777777',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '',
      ],
    },
    msg: 'A version 1 program that is not a taproot output is not checked',
    result: true,
  },
  a_later_witness_version_is_not_checked: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '52207777777777777777777777777777777777777777777777777777777777777777',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '',
      ],
    },
    msg: 'A witness program of a version that is not known is not checked',
    result: true,
  },
  a_taproot_key_spend_with_a_valid_signature_is_valid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '5120a674c2b152a383126b1e2a3a0683eb07a4d6568983a73dfb26dec2a7a9fb0643',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        '0245cbf2238d29e667faaea474e2d7648681c820a1acab8bc6fc405b6376866243e4d00ad8874e7409d9776fd1513816d9b0c9a546a144cae41353f2968aefa8',
      ],
    },
    msg: 'A taproot key spend with a valid signature is valid',
    result: true,
  },
  a_taproot_leaf_spend_with_a_valid_signature_is_valid: {
    args: {
      script_sig: '',
      spent: [
        {
          script: '51202d5f0e6381d7ae8ac0398aed9667dce8ae22ec0052ff0d7f4da46dafc4e30108',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      witness: [
        'aefb7af5eb0950554118e96e16c43b96da9ac89c59cf7660756721b92615d437269e9bf3942917a0b669d28d26a6157f81201a08c85ac4a79411f4981be08a09',
        '204d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766ac',
        'c11b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f',
      ],
    },
    msg: 'A taproot leaf script spend with a valid signature is valid',
    result: true,
  },
  a_p2sh_redeem_script_over_520_bytes_is_invalid: {
    args: p2shSpend({redeem: `${pushOf('00'.repeat(543))}51`}),
    msg: 'A P2SH redeem script pushed with over 520 bytes is invalid',
    result: false,
  },
  a_p2sh_redeem_script_of_520_bytes_is_not_rejected: {
    args: p2shSpend({redeem: `${pushOf('00'.repeat(516))}51`}),
    msg: 'A P2SH redeem script of 520 bytes is not rejected',
    result: true,
  },
  a_p2sh_script_sig_that_does_not_only_push_is_invalid: {
    args: p2shSpend({redeem: '51', start: '76'}),
    msg: 'A P2SH scriptSig with an opcode that does not push is invalid',
    result: false,
  },
  a_p2sh_script_sig_pushing_a_small_number_is_not_rejected: {
    args: p2shSpend({redeem: '51', start: '51'}),
    msg: 'A P2SH scriptSig that pushes a small number is not rejected',
    result: true,
  },
  a_script_sig_that_does_not_decode_is_invalid: {
    args: unknownSpend({script_sig: '0201'}),
    msg: 'A scriptSig that does not decode is invalid whatever it spends',
    result: false,
  },
  a_script_sig_pushing_over_520_bytes_is_invalid: {
    args: unknownSpend({script_sig: pushOf('00'.repeat(521))}),
    msg: 'A scriptSig pushing over 520 bytes is invalid whatever it spends',
    result: false,
  },
  a_script_sig_over_10000_bytes_is_invalid: {
    args: unknownSpend({script_sig: '61'.repeat(10001)}),
    msg: 'A scriptSig over 10,000 bytes is invalid whatever it spends',
    result: false,
  },
  a_witness_element_over_520_bytes_is_invalid: {
    args: p2wshSpend({script: '7551', stack: ['00'.repeat(521)]}),
    msg: 'A P2WSH witness element over 520 bytes is invalid',
    result: false,
  },
  a_witness_element_of_520_bytes_is_not_rejected: {
    args: p2wshSpend({script: '7551', stack: ['00'.repeat(520)]}),
    msg: 'A P2WSH witness element of 520 bytes is not rejected',
    result: true,
  },
  a_witness_script_over_10000_bytes_is_invalid: {
    args: p2wshSpend({script: scriptOfLength(10001), stack: []}),
    msg: 'A P2WSH witness script over 10,000 bytes is invalid',
    result: false,
  },
  a_witness_script_of_10000_bytes_is_not_rejected: {
    args: p2wshSpend({script: scriptOfLength(10000), stack: []}),
    msg: 'A P2WSH witness script of 10,000 bytes is not rejected',
    result: true,
  },
  an_empty_redeem_script_pushed_with_op_0_is_not_rejected: {
    args: p2shSpend({redeem: '', start: '51'}),
    msg: 'An empty P2SH redeem script pushed with OP_0 is not rejected',
    result: true,
  },
  an_empty_redeem_script_pushed_with_op_pushdata1_is_not_rejected: {
    args: {...p2shSpend({redeem: ''}), script_sig: '514c00'},
    msg: 'An empty P2SH redeem script pushed with OP_PUSHDATA1 is the same',
    result: true,
  },
  a_redeem_script_pushed_with_op_1negate_is_invalid: {
    args: {...p2shSpend({redeem: '81'}), script_sig: '4f'},
    msg: 'A redeem script pushed with OP_1NEGATE is a disabled opcode',
    result: false,
  },
  a_p2sh_script_sig_with_op_reserved_is_invalid: {
    args: p2shSpend({redeem: '51', start: '50'}),
    msg: 'A P2SH scriptSig with OP_RESERVED fails when it runs',
    result: false,
  },
  a_p2sh_script_sig_without_elements_is_invalid: {
    args: {...p2shSpend({redeem: '51'}), script_sig: ''},
    msg: 'A P2SH scriptSig that pushes nothing has no redeem script',
    result: false,
  },
  an_empty_redeem_script_leaving_an_empty_stack_is_invalid: {
    args: p2shSpend({redeem: ''}),
    msg: 'An empty P2SH redeem script that leaves an empty stack is invalid',
    result: false,
  },
  an_empty_redeem_script_leaving_a_false_value_is_invalid: {
    args: p2shSpend({redeem: '', start: '00'}),
    msg: 'An empty P2SH redeem script that leaves a false value is invalid',
    result: false,
  },
  an_empty_redeem_script_leaving_a_negative_zero_is_invalid: {
    args: p2shSpend({redeem: '', start: '0180'}),
    msg: 'An empty P2SH redeem script leaving a negative zero is invalid',
    result: false,
  },
  a_redeem_script_that_only_pushes_true_is_valid: {
    args: p2shSpend({redeem: '51'}),
    msg: 'A P2SH redeem script that only pushes a true value is valid',
    result: true,
  },
  a_redeem_script_that_only_pushes_false_is_invalid: {
    args: p2shSpend({redeem: '00'}),
    msg: 'A P2SH redeem script that only pushes a false value is invalid',
    result: false,
  },
  a_bare_output_that_only_pushes_true_is_valid: {
    args: bareSpend({script: '51', script_sig: ''}),
    msg: 'A bare output that only pushes a true value is valid',
    result: true,
  },
  a_bare_output_that_only_pushes_false_is_invalid: {
    args: bareSpend({script: '00', script_sig: ''}),
    msg: 'A bare output that only pushes a false value is invalid',
    result: false,
  },
  a_witness_script_leaving_one_true_element_is_valid: {
    args: p2wshSpend({script: '51', stack: []}),
    msg: 'A P2WSH script that leaves exactly one true element is valid',
    result: true,
  },
  a_witness_script_leaving_two_elements_is_invalid: {
    args: p2wshSpend({script: '51', stack: ['01']}),
    msg: 'A P2WSH script that leaves more than one element is invalid',
    result: false,
  },
  a_disabled_opcode_where_it_does_not_run_is_invalid: {
    args: p2shSpend({redeem: '00637e6851'}),
    msg: 'A disabled opcode in a branch that does not run is invalid',
    result: false,
  },
  op_verif_where_it_does_not_run_is_invalid: {
    args: p2shSpend({redeem: '0063656851'}),
    msg: 'OP_VERIF in a branch that does not run is invalid',
    result: false,
  },
  a_script_with_201_opcodes_is_not_rejected: {
    args: p2shSpend({redeem: `${'61'.repeat(201)}51`}),
    msg: 'A script with 201 opcodes that are not pushes is not rejected',
    result: true,
  },
  a_script_with_202_opcodes_is_invalid: {
    args: p2shSpend({redeem: `${'61'.repeat(202)}51`}),
    msg: 'A script with over 201 opcodes that are not pushes is invalid',
    result: false,
  },
  a_script_sig_with_a_disabled_opcode_is_invalid: {
    args: unknownSpend({script_sig: '7e'}),
    msg: 'A scriptSig with a disabled opcode is invalid whatever it spends',
    result: false,
  },
  a_p2sh_script_sig_of_999_elements_is_not_rejected: {
    args: p2shSpend({redeem: '', start: '51'.repeat(998)}),
    msg: 'A P2SH scriptSig pushing 999 elements is not rejected',
    result: true,
  },
  a_p2sh_script_sig_of_1000_elements_is_invalid: {
    args: p2shSpend({redeem: '', start: '51'.repeat(999)}),
    msg: 'A P2SH scriptSig pushing 1000 elements runs over the stack limit',
    result: false,
  },
  a_redeem_script_with_an_endif_without_an_if_is_invalid: {
    args: p2shSpend({redeem: '6851'}),
    msg: 'A P2SH redeem script with an unbalanced OP_ENDIF is invalid',
    result: false,
  },
  a_redeem_script_with_balanced_conditionals_is_not_rejected: {
    args: p2shSpend({redeem: '00636851'}),
    msg: 'A P2SH redeem script with balanced conditionals is not rejected',
    result: true,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const tx = legacyTx({transaction: args.transaction});

    const parts = transactionParts({transaction: tx});

    const isValid = isValidFinalSpend({
      parts,
      hashes: witnessSharedHashes({parts}),
      script_sig: args.script_sig,
      spent: args.spent[args.vin],
      taproot_hashes: taprootSharedHashes({parts, spent: args.spent}),
      vin: args.vin,
      witness: args.witness.map(hexAsBuffer),
    });

    equal(isValid, result, 'Got expected validity');

    return;
  });
});
