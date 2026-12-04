#!/usr/bin/env node
import { WeondClient, scrubSecrets } from '../src/client.mjs';
import { startStdioServer } from '../src/server.mjs';

try {
  const client = new WeondClient();
  startStdioServer(client);
} catch (err) {
  process.stderr.write(`weond-mcp startup error: ${scrubSecrets(err?.message || String(err))}\n`);
  process.exitCode = 1;
}
