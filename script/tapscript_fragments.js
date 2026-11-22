const {hashLockPushesCount} = require('./constants');
const {lockTimeThreshold} = require('./../psbts/constants');
const {maxStackElementsCount} = require('./constants');
const scriptTokens = require('./script_tokens');
const {sequenceTypeFlag} = require('./../psbts/constants');
const tapscriptFragment = require('./tapscript_fragment');

const elementsOf = n => !!n.keys ? n.keys.length : Number(!!n.hash);
const {max} = Math;
const pushesCount = 1;
const pushesOf = n => !!n.hash ? hashLockPushesCount : pushesCount;

/** Get the miniscript fragments of a tapscript that joins them with and_v

  A tapscript is read as the and_v of its fragments, the way that miniscript
  encodes it: each fragment but the last checks its condition and leaves
  nothing, and the last fragment leaves the result of the script.

  As miniscript requires, the script needs a signature, has each key once,
  does not mix height and time timelocks of the same kind, and can be run
  within the limit of 1000 stack elements. Other scripts have no fragments,
  and a script that would need more than 1000 stack elements is marked.

  {
    script: <Tapscript Hex String>
  }

  @returns
  {
    [is_over_stack_limit]: <Script Needs Over 1000 Stack Elements Bool>
    [fragments]: [{
      [after]: <Absolute Timelock Number>
      [hash]: <Hashlock Hash Hex String>
      [hash_function]: <Hashlock Hash Function Name String>
      [keys]: [<X Only Public Key Hex String>]
      [older]: <Relative Timelock Number>
      [required]: <Required Signatures Count Number>
    }]
  }
*/
module.exports = ({script}) => {
  const fragments = [];
  const {tokens} = scriptTokens({script});

  // Exit early when the script cannot be split into its tokens
  if (!tokens) {
    return {};
  }

  for (let start = 0; start < tokens.length;) {
    const {fragment, is_verify, next} = tapscriptFragment({start, tokens});

    const isLast = next === tokens.length;

    // Each fragment but the last one is a verify fragment
    if (!fragment || is_verify === isLast) {
      return {};
    }

    fragments.push(fragment);

    start = next;
  }

  const afters = fragments.filter(n => !!n.after).map(n => n.after);
  const keys = fragments.flatMap(n => n.keys || []);
  const olders = fragments.filter(n => !!n.older).map(n => n.older);

  const afterKinds = new Set(afters.map(n => n < lockTimeThreshold));
  const olderKinds = new Set(olders.map(n => !!(n & sequenceTypeFlag)));

  // A miniscript needs a signature, and has each of its keys only once
  if (!keys.length || new Set(keys).size !== keys.length) {
    return {};
  }

  // Height and time timelocks of the same kind cannot both be satisfied
  if (afterKinds.size > 1 || olderKinds.size > 1) {
    return {};
  }

  const empty = {elements: 0, peak: 0};

  // A fragment runs over its witness elements and those of later fragments
  const stack = fragments.reduceRight((sum, fragment) => {
    const elements = sum.elements + elementsOf(fragment);

    const peak = max(sum.peak, elements + pushesOf(fragment));

    return {elements, peak};
  },
  empty);

  // A script that needs more than 1000 stack elements can never be spent
  if (stack.peak > maxStackElementsCount) {
    return {is_over_stack_limit: true};
  }

  return {fragments};
};
