// A TLS server and its client with the key of a file: tests/provider.rs. The
// arguments are the folder of the files and the names of the keys.
const { readFileSync } = require('node:fs');
const tls = require('node:tls');
console.log(process.version, process.execPath, process.versions.openssl);
const [folder, ...names] = process.argv.slice(1);

function handshake(version, name) {
  return new Promise((resolve, reject) => {
    const cert = readFileSync(`${folder}/${name}.pem`);
    const key = readFileSync(`${folder}/${name}.key`);
    // The keys of the curve, one for each handshake, are made by the default provider, and not by
    // this one.
    const server = tls.createServer({ cert, key, ecdhCurve: 'P-256' }, (socket) => {
      socket.end(`hello, ${name}`);
    });
    const failed = (why) => { server.close(); reject(why); };
    server.on('tlsClientError', failed);
    server.listen(0, '127.0.0.1', () => {
      const client = tls.connect({
        port: server.address().port,
        host: '127.0.0.1',
        servername: 'localhost',
        ca: readFileSync(`${folder}/ca.pem`),
        minVersion: version,
        maxVersion: version,
      });
      let text = '';
      client.on('data', (part) => { text += part; });
      client.on('end', () => {
        server.close();
        console.log('answered', client.getProtocol() ?? version, text);
        resolve();
      });
      client.on('error', failed);
    });
  });
}

// What fails is said inside.
void (async () => {
  for (const name of names) {
    for (const version of ['TLSv1.3', 'TLSv1.2']) {
      try {
        await handshake(version, name);
      } catch (why) {
        console.log('failed', name, version, why.code, why.message);
        process.exitCode = 1;
      }
    }
  }
})();
