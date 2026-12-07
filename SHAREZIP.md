# ShareZip Desktop Commander

Custom edition maintained by Rohan Kells (https://github.com/kellsrohan).

Upstream Desktop Commander remains MIT licensed; retain its licence and attribution. Use a separate checkout and local stdio MCP transport under the owner OS account. Do not expose a network listener or enroll the custom build in an external relay without separate authentication verification. Existing installations remain untouched.

Build: npm ci --ignore-scripts --include=dev, then npm run build. Launch with node dist/index.js from an owner-controlled MCP client. Verify tools/list and a harmless terminal operation before use.
