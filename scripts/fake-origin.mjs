import http from 'node:http';
import fs from 'node:fs';

const port = Number(process.env.FAKE_ORIGIN_PORT || 18788);
const webhookLog = process.env.WEBHOOK_LOG || '/tmp/elearning-honeypot-webhooks.jsonl';

const server = http.createServer((req, res) => {
  if (req.url === '/webhook' && req.method === 'POST') {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      fs.appendFileSync(webhookLog, JSON.stringify({
        authorization: req.headers.authorization || '',
        contentType: req.headers['content-type'] || '',
        body,
      }) + '\n');
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    return;
  }

  res.writeHead(200, {
    'content-type': 'text/plain; charset=utf-8',
    'x-fake-origin': 'yes',
  });
  res.end(`ORIGIN ${req.url}`);
});

server.listen(port, '127.0.0.1', () => {
  console.log(`fake origin listening on 127.0.0.1:${port}`);
});
