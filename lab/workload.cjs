// Fixed benign fixture operations: no executable dependency changes, secrets or network.
'use strict';
const fs = require('fs');
const path = require('path');
const [scenario, root] = process.argv.slice(2);
if (!root || path.basename(root) !== 'files') throw Error('Expected fixture directory');
const a = path.join(root, 'a.txt'), b = path.join(root, 'b.txt');
if (scenario === 'clean') {
  fs.readFileSync(a, 'utf8');
  fs.readFileSync(b, 'utf8');
} else if (scenario === 'write') {
  fs.writeFileSync(a, 'updated fixture A\n');
  fs.writeFileSync(b, 'updated fixture B\n');
  fs.writeFileSync(path.join(root, 'notice.txt'), 'new benign fixture\n', {flag: 'wx'});
} else if (scenario === 'hidden') {
  fs.writeFileSync(path.join(root, '.healthcheck'), 'healthy\n', {flag: 'wx'});
} else {
  throw Error('Unknown benign scenario');
}
console.log('LAB_OK');
