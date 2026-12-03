'use strict';
const config = require('./config');
const { createApp } = require('./app');

const server = createApp().listen(config.port, () => {
  console.log(`Pet adoption app listening on http://localhost:${config.port}`);
});

server.headersTimeout = 20_000;
server.requestTimeout = 30_000;

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => server.close(() => process.exit(0)));
}
