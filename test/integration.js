const {join} = require('node:path');
const {readdirSync} = require('node:fs');
const {run} = require('node:test');
const {spec} = require('node:test/reporters');

const concurrency = 3;
const timeout = 1000 * 60 * 5;

const dirs = ['integration'];

const asPath = file => join(file.path || file.parentPath, file.name);
const flatten = arr => [].concat(...arr);

// Integration tests run against LND and Core in Docker, apart from npm test
const files = flatten(dirs.map(dir => {
  return readdirSync(join(__dirname, dir), {withFileTypes: true}).map(asPath);
}));

const stream = run({concurrency, files, timeout});

// The run reports a failure by its exit status, so CI fails along with it
stream.on('test:fail', () => process.exitCode = 1);

stream.compose(spec).pipe(process.stdout);
