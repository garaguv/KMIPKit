// The same packages from CommonJS: `require` of an ES module.
const { Policy } = require('kmipkit-agility');
const { Tag } = require('kmipkit/constants');

if (!Number.isInteger(Tag.NAME)) throw new Error('kmipkit/constants has no tags');
console.log(`from CommonJS: ${Policy.fromYaml('format: 1\nname: smoke\nrules: []\n').name}`);
