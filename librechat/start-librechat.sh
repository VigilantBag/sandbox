#!/bin/sh
# Internet-only code sandbox: localhost:3114 relay to the bridge Code API (restarted if it exits).
( while true; do env -u NODE_OPTIONS node /app/code-bridge-relay.cjs; sleep 2; done ) &
cd /app/api/server
exec node index.js
