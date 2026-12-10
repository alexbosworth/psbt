const {deepStrictEqual} = require('node:assert').strict;
const test = require('node:test');
const {throws} = require('node:assert').strict;

const parseDnssecProof = require('./../../checks/parse_dnssec_proof');
const proofs = require('./../fixtures/bip353_dnssec_proofs');

const {from} = Buffer;

const ascii = text => from(text, 'ascii').toString('hex');
const label = n => n.toString(16).padStart(2, '0') + '61'.repeat(n);
const named = (name, proof) => {
  return (name.length / 2).toString(16).padStart(2, '0') + name + proof;
};

// A TXT record for a with 1 byte of data: name, type, class, TTL and data
const record = '016100' + '0010' + '0001' + '0000001e' + '0001' + '61';
const recordData = '0010' + '0001' + '0000001e' + '0001' + '61';

// Test scenarios
const tests = {
  a_name_and_one_record_are_parsed: {
    args: {value: named(ascii('a@b'), record)},
    msg: 'A name and one record are parsed',
    result: {name: 'a@b', proof: record},
  },
  a_name_and_two_records_are_parsed: {
    args: {value: named(ascii('user@domain.com'), record + record)},
    msg: 'A name and two records are parsed',
    result: {name: 'user@domain.com', proof: record + record},
  },
  an_owner_name_of_255_bytes_is_parsed: {
    args: {
      value: named(
        ascii('a@b'),
        label(63) + label(63) + label(63) + label(61) + '00' + recordData
      ),
    },
    msg: 'An owner name of 255 bytes is parsed',
    result: {
      name: 'a@b',
      proof: label(63) + label(63) + label(63) + label(61) + '00' + recordData,
    },
  },
  an_empty_value_is_rejected: {
    args: {value: ''},
    err: 'ExpectedHumanReadableNameForDnssecProof',
    msg: 'An empty value is rejected',
  },
  an_empty_name_is_rejected: {
    args: {value: '00' + record},
    err: 'ExpectedHumanReadableNameForDnssecProof',
    msg: 'An empty name is rejected',
  },
  a_name_longer_than_the_value_is_rejected: {
    args: {value: '05' + ascii('a@b')},
    err: 'ExpectedFullHumanReadableNameForDnssecProof',
    msg: 'A name longer than the value is rejected',
  },
  a_name_with_a_space_is_rejected: {
    args: {value: named(ascii('a@ b'), record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name with a space is rejected',
  },
  a_name_that_is_not_ascii_is_rejected: {
    args: {value: named(ascii('a@') + 'e282bf', record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name that is not ASCII is rejected',
  },
  a_name_with_the_bitcoin_prefix_is_rejected: {
    args: {value: named('e282bf' + ascii('a@b'), record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name with the bitcoin sign prefix is rejected',
  },
  a_name_without_a_domain_separator_is_rejected: {
    args: {value: named(ascii('ab'), record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name without a domain separator is rejected',
  },
  a_name_with_two_domain_separators_is_rejected: {
    args: {value: named(ascii('a@b@c'), record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name with two domain separators is rejected',
  },
  a_name_without_a_user_is_rejected: {
    args: {value: named(ascii('@b'), record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name without a user is rejected',
  },
  a_name_without_a_domain_is_rejected: {
    args: {value: named(ascii('a@'), record)},
    err: 'InvalidHumanReadableNameForDnssecProof',
    msg: 'A name without a domain is rejected',
  },
  a_name_without_a_proof_is_rejected: {
    args: {value: named(ascii('a@b'), '')},
    err: 'ExpectedResourceRecordsForDnssecProof',
    msg: 'A name without a proof is rejected',
  },
  a_compressed_owner_name_is_rejected: {
    args: {value: named(ascii('a@b'), 'c00c' + recordData)},
    err: 'UnexpectedCompressedNameInDnssecProof',
    msg: 'A compressed owner name is rejected',
  },
  a_label_longer_than_63_bytes_is_rejected: {
    args: {value: named(ascii('a@b'), label(64) + '00' + recordData)},
    err: 'InvalidNameLabelInDnssecProof',
    msg: 'A label longer than 63 bytes is rejected',
  },
  an_owner_name_longer_than_255_bytes_is_rejected: {
    args: {
      value: named(
        ascii('a@b'),
        label(63) + label(63) + label(63) + label(62) + '00' + recordData
      ),
    },
    err: 'UnexpectedNameLengthInDnssecProof',
    msg: 'An owner name longer than 255 bytes is rejected',
  },
  an_owner_name_without_an_end_is_rejected: {
    args: {value: named(ascii('a@b'), '0161')},
    err: 'ExpectedFullResourceRecordInDnssecProof',
    msg: 'An owner name without an end is rejected',
  },
  a_label_past_the_end_of_the_proof_is_rejected: {
    args: {value: named(ascii('a@b'), '0561')},
    err: 'ExpectedFullResourceRecordInDnssecProof',
    msg: 'A label past the end of the proof is rejected',
  },
  a_record_without_its_fixed_fields_is_rejected: {
    args: {value: named(ascii('a@b'), '016100' + '0010' + '0001')},
    err: 'ExpectedFullResourceRecordInDnssecProof',
    msg: 'A record without its fixed fields is rejected',
  },
  a_record_with_short_data_is_rejected: {
    args: {value: named(ascii('a@b'), record.slice(0, -2))},
    err: 'ExpectedFullResourceRecordInDnssecProof',
    msg: 'A record with less data than its length is rejected',
  },
  a_partial_record_after_a_record_is_rejected: {
    args: {value: named(ascii('a@b'), record + '01')},
    err: 'ExpectedFullResourceRecordInDnssecProof',
    msg: 'A partial record after a complete record is rejected',
  },
};

// Every BIP 353 example proof is well formed, even the invalid ones
proofs.forEach(({description, is_valid_bip353_proof, name, proof, value}) => {
  const kind = is_valid_bip353_proof ? 'A valid' : 'An invalid';

  tests[`bip353_${description}`] = {
    args: {value},
    msg: `${kind} BIP 353 example proof is parsed: ${description}`,
    result: {name, proof},
  };
});

// Run the tests
Object.keys(tests).map(t => tests[t]).forEach(({args, err, msg, result}) => {
  return test(msg, () => {
    const value = from(args.value, 'hex');

    if (!!err) {
      const call = () => parseDnssecProof({value});

      throws(call, new Error(err), 'Got expected error');

      return;
    }

    deepStrictEqual(parseDnssecProof({value}), result, 'Got expected result');

    return;
  });
});
