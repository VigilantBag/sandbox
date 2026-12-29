// Forwards this container's localhost:3114 to the internet-only bridge Code API on the host
// (~/code-interpreter/attached, published on the Docker host gateway at :3114). LibreChat only
// accepts an http:// code environment on localhost. Runs inside the LibreChat API container
// (started by start-librechat.sh), so a container restart or reboot can never separate it.
'use strict';
const net = require('net');
const TARGET_HOST = process.env.CODE_BRIDGE_HOST || 'host.docker.internal';
const TARGET_PORT = Number(process.env.CODE_BRIDGE_PORT || 3114);
const LISTEN_PORT = Number(process.env.CODE_BRIDGE_LOCAL_PORT || 3114);
const server = net.createServer((client) => {
  const upstream = net.connect({ host: TARGET_HOST, port: TARGET_PORT });
  const close = () => { client.destroy(); upstream.destroy(); };
  client.on('error', close); upstream.on('error', close);
  client.pipe(upstream); upstream.pipe(client);
});
server.on('error', (e) => { console.error(`[code-bridge-relay] ${e.message}`); process.exit(1); });
server.listen(LISTEN_PORT, '127.0.0.1', () =>
  console.log(`[code-bridge-relay] 127.0.0.1:${LISTEN_PORT} -> ${TARGET_HOST}:${TARGET_PORT}`));
