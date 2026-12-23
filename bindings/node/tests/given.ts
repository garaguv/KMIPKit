/** The names a fragment of the documentation may use without making them, and their types. */
export const GIVEN: Record<string, string> = {
  client: "import('kmipkit').Client",
  pool: "import('kmipkit').Pool",
  asyncPool: "import('kmipkit').AsyncPool",
  options: "import('kmipkit').Options",
  key: 'string',
  publicKey: 'string',
  privateKey: 'string',
  wrappingKey: 'string',
  data: 'Buffer',
  ciphertext: 'Buffer',
  signature: 'Buffer',
  certificateRequest: 'Buffer',
  handler: "import('kmipkit').Handler",
};
