'use strict';
// Integrity manifest management. Run `npm run integrity:init` after an intentional
// upgrade, and `npm run integrity:verify` at any time to compare current files.
const integrity = require('../lib/integrity');

const command = process.argv[2] || 'verify';

if (command === 'init') {
  const payload = integrity.writeManifest();
  console.log(`Integrity manifest written for ${Object.keys(payload.files).length} protected files.`);
  process.exit(0);
}

if (command === 'verify') {
  const result = integrity.verify();
  if (!result.initialised) {
    console.log('No integrity manifest exists yet. Run `npm run integrity:init` to create one.');
    process.exit(0);
  }
  if (result.reason) {
    console.error('Integrity verification failed:', result.reason);
    process.exit(1);
  }
  if (result.changed.length || result.missing.length) {
    console.error('Integrity verification failed.');
    if (result.changed.length) console.error('  Changed: ' + result.changed.join(', '));
    if (result.missing.length) console.error('  Missing: ' + result.missing.join(', '));
    console.error('Review the changes, then run `npm run integrity:init` if they are intentional.');
    process.exit(1);
  }
  console.log('Integrity manifest verified: all protected files match.');
  process.exit(0);
}

console.error('Usage: node scripts/integrity.cjs [init|verify]');
process.exit(2);
