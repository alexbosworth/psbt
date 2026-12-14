const generateScenario = require('./scenario');

const defaultRuns = 150;
const firstSeed = 1;

// Smaller scenarios to try: fewer inputs, fewer outputs, simpler inputs
const smallerScenarios = scenario => {
  const {inputs} = scenario;
  const smaller = [];

  // Each input is removed in turn
  if (inputs.length > 1) {
    inputs.forEach((_, i) => {
      const remaining = inputs.filter((_, j) => j !== i);

      smaller.push({
        ...scenario,
        inputs: remaining,
        outputs: Math.max(remaining.length, scenario.outputs - 1),
      });
    });
  }

  // An extra output is removed
  if (scenario.outputs > inputs.length) {
    smaller.push({...scenario, outputs: inputs.length});
  }

  // Each input is made simpler
  inputs.forEach((input, i) => {
    const simpler = [
      {has_stray: false},
      {sighash: undefined},
      {is_known: true},
      {state: 'fresh'},
      {participants: input.participants.slice(0, 2)},
    ];

    simpler.forEach(change => {
      const changed = {...input, ...change};

      // Exit early when the change makes no difference
      if (JSON.stringify(changed) === JSON.stringify(input)) {
        return;
      }

      smaller.push({
        ...scenario,
        inputs: inputs.map((n, j) => j === i ? changed : n),
      });
    });
  });

  return smaller;
};

// The error of a property on a scenario, or nothing when it holds
const errorOf = (property, scenario) => {
  try {
    property({scenario});

    return null;
  } catch (err) {
    return err;
  }
};

/** Check that a property holds for generated scenarios

  A failing scenario is shrunk to a smaller scenario that still fails, and
  reported with its seed. PROPERTY_RUNS sets how many scenarios are checked
  and PROPERTY_SEED checks the scenario of one seed.

  {
    property: <Property Function That Throws When It Does Not Hold>
  }

  @throws
  <Property Does Not Hold Error>
*/
module.exports = ({property}) => {
  const runs = Number(process.env.PROPERTY_RUNS) || defaultRuns;
  const onlySeed = Number(process.env.PROPERTY_SEED) || undefined;

  const seeds = !!onlySeed ? [onlySeed] : Array.from({length: runs}).map(
    (_, i) => firstSeed + i
  );

  seeds.forEach(seed => {
    let scenario = generateScenario({seed});
    let err = errorOf(property, scenario);

    // Exit early when the property holds for this scenario
    if (!err) {
      return;
    }

    // Shrink the failing scenario while a smaller one still fails
    let isShrinking = true;

    while (isShrinking) {
      isShrinking = false;

      for (const smaller of smallerScenarios(scenario)) {
        const smallerErr = errorOf(property, smaller);

        if (!!smallerErr) {
          scenario = smaller;
          err = smallerErr;
          isShrinking = true;

          break;
        }
      }
    }

    throw new Error(
      `Property fails for seed ${seed}: ${err.message}\n` +
      `Smallest failing scenario: ${JSON.stringify(scenario)}`,
      {cause: err}
    );
  });

  return;
};
