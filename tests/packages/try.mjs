// The two npm packages, imported: the C libraries they carry load, each with
// its OpenSSL, and one reads a policy.
import { abiVersion, libraryVersion, opensslVersion } from 'kmipkit';
import { Policy } from 'kmipkit-agility';

console.log(`kmipkit_c ${libraryVersion()}, ${opensslVersion()}`);
console.log(`ABI ${abiVersion()}`);
const policy = Policy.fromYaml('format: 1\nname: smoke\nrules: []\n');
console.log(`kmipkit_agility_c read the policy ${policy.name}`);
