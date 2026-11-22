const {equal} = require('node:assert').strict;
const test = require('node:test');

const isValidSignature = require('./../../spends/is_valid_input_signature');
const legacyTx = require('./../../transactions/legacy_transaction_components');
const {taprootSharedHashes} = require('./../../sighash');
const {transactionParts} = require('./../../sighash');
const {witnessSharedHashes} = require('./../../sighash');

const hexAsBuffer = hex => Buffer.from(hex, 'hex');

// Test scenarios
const tests = {
  a_partial_signature_of_its_key_is_valid: {
    args: {
      input: {},
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '02024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      value: '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
    },
    msg: 'A partial signature of the key that it is for is valid',
    result: true,
  },
  a_partial_signature_of_another_key_is_invalid: {
    args: {
      input: {},
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '0202531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337',
      value: '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
    },
    msg: 'A partial signature of another key is invalid',
    result: false,
  },
  a_partial_signature_that_cannot_be_decoded_is_invalid: {
    args: {
      input: {},
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '02024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      value: '3030',
    },
    msg: 'A partial signature that cannot be decoded is invalid',
    result: false,
  },
  a_partial_signature_without_a_script_to_sign_is_invalid: {
    args: {
      input: {},
      spent: [
        {},
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '02024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
      value: '3044022050bd3395108284c851eeef937d2a65eb0445c527c40f5ed772a5f292b8e35fec0220052d6374c2b44107f1cef2af0d51615b653acb0538300eaef5faf05c7155a3de01',
    },
    msg: 'A partial signature of an input without a known script is invalid',
    result: false,
  },
  a_partial_signature_for_a_witness_script_is_valid: {
    args: {
      input: {
        witness_script: '5221024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d07662102531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe3372103462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b53ae',
      },
      spent: [
        {
          script: '00209c1578afa96cc10c6e865e1e14b40d2956f60d54c59b67b12b67a0a2380a145c',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '0202531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337',
      value: '304402203e3cc7f262064e6241fc6bdc50d26da046d5b1ecc5f5cdc00de81407fe31e9a102200c40e0d3330ac1b8bf038a5bedf79fddd4d3ecede7f1cd650905c4512ea5dc4c01',
    },
    msg: 'A partial signature for a witness script is valid',
    result: true,
  },
  a_key_spend_signature_of_the_output_key_is_valid: {
    args: {
      input: {},
      spent: [
        {
          script: '5120a674c2b152a383126b1e2a3a0683eb07a4d6568983a73dfb26dec2a7a9fb0643',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '13',
      value: '0245cbf2238d29e667faaea474e2d7648681c820a1acab8bc6fc405b6376866243e4d00ad8874e7409d9776fd1513816d9b0c9a546a144cae41353f2968aefa8',
    },
    msg: 'A key spend signature of the output key is valid',
    result: true,
  },
  a_key_spend_signature_of_another_output_is_invalid: {
    args: {
      input: {},
      spent: [
        {
          script: '512062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '13',
      value: '0245cbf2238d29e667faaea474e2d7648681c820a1acab8bc6fc405b6376866243e4d00ad8874e7409d9776fd1513816d9b0c9a546a144cae41353f2968aefa8',
    },
    msg: 'A key spend signature of another output key is invalid',
    result: false,
  },
  a_key_spend_signature_for_an_output_that_is_not_taproot_is_invalid: {
    args: {
      input: {},
      spent: [
        {
          script: '0014ebc0ee0b2ab9e8277a600c251475e22a3241a1c1',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '13',
      value: '0245cbf2238d29e667faaea474e2d7648681c820a1acab8bc6fc405b6376866243e4d00ad8874e7409d9776fd1513816d9b0c9a546a144cae41353f2968aefa8',
    },
    msg: 'A key spend signature for an output that is not taproot is invalid',
    result: false,
  },
  a_key_spend_signature_without_a_spent_output_is_invalid: {
    args: {
      input: {},
      spent: [
        {},
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '13',
      value: '0245cbf2238d29e667faaea474e2d7648681c820a1acab8bc6fc405b6376866243e4d00ad8874e7409d9776fd1513816d9b0c9a546a144cae41353f2968aefa8',
    },
    msg: 'A key spend signature without a known spent output is invalid',
    result: false,
  },
  a_script_spend_signature_of_its_leaf_key_is_valid: {
    args: {
      input: {},
      spent: [
        {
          script: '5120a674c2b152a383126b1e2a3a0683eb07a4d6568983a73dfb26dec2a7a9fb0643',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '14531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337b4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
      value: 'c812d3f33f3df6bf18c7494280b508d922e1e19c646ecceff654c87097c8add7c183b8c81a87087b0038534dd5c2905f398e5d86dde07b438384096b6e9adf36',
    },
    msg: 'A script spend signature of its leaf key and leaf is valid',
    result: true,
  },
  a_script_spend_signature_of_another_leaf_key_is_invalid: {
    args: {
      input: {},
      spent: [
        {
          script: '5120a674c2b152a383126b1e2a3a0683eb07a4d6568983a73dfb26dec2a7a9fb0643',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '14462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0bb4e5ca5925d9ce697c25442ed366680a0ae5dd6d6d9546e4088e0efb363cb1d7',
      value: 'c812d3f33f3df6bf18c7494280b508d922e1e19c646ecceff654c87097c8add7c183b8c81a87087b0038534dd5c2905f398e5d86dde07b438384096b6e9adf36',
    },
    msg: 'A script spend signature of another leaf key is invalid',
    result: false,
  },
  a_value_that_is_not_a_signature_is_invalid: {
    args: {
      input: {},
      spent: [
        {
          script: '5120a674c2b152a383126b1e2a3a0683eb07a4d6568983a73dfb26dec2a7a9fb0643',
          tokens: 100000,
        },
      ],
      transaction: '020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01905f010000000000160014555555555555555555555555555555555555555500000000',
      vin: 0,
      type: '17',
      value: '4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
    },
    msg: 'A value of a taproot input that is not a signature is invalid',
    result: false,
  },
};

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, msg, result}) => {
  return test(msg, () => {
    const tx = legacyTx({transaction: args.transaction});

    const parts = transactionParts({transaction: tx});

    const isValid = isValidSignature({
      parts,
      hashes: witnessSharedHashes({parts}),
      input: args.input,
      spent: args.spent[args.vin],
      taproot_hashes: taprootSharedHashes({parts, spent: args.spent}),
      type: hexAsBuffer(args.type),
      value: hexAsBuffer(args.value),
      vin: args.vin,
    });

    equal(isValid, result, 'Got expected validity');

    return;
  });
});
