#!/usr/bin/env node
// Strict byte-for-byte apples-to-apples Node.js v24 counterpart to apples_to_apples.pl.
import http from 'node:http';

let host = '127.0.0.1';
let port = 0;
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === '--host') host = process.argv[++i];
  else if (process.argv[i] === '--port') port = Number(process.argv[++i]);
}

const TOPICS = ['Linux', 'Perl', 'Hardware', 'BSD', 'AskSlashBBS'];
const STORIES = [];
for (let i = 1; i <= 25; i++) {
  const topic = TOPICS[(i - 1) % 5];
  STORIES.push({
    id: i,
    title: `Y2K Dispatch #${i}: ${topic} Runtime & Kernel Benchmarks`,
    author: `cmdr_${i}`,
    topic,
    score: 10 + (i % 7),
    comments: 8,
    body: `Zero-dependency classic Perl 5 and non-blocking select() multiplexing deliver 2030 throughput on story ${i}.`,
  });
}

function esc(s) {
  if (!/[&<>"]/.test(s)) return s;
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderHome() {
  const parts = [
    '<!DOCTYPE HTML><html><head><title>SlashBBS</title></head><body bgcolor="#ffffff">',
    '<table width="100%" bgcolor="#006666"><tr><td><font color="#ffffff"><b>SlashBBS</b></font></td></tr></table>',
  ];
  for (const s of STORIES) {
    parts.push(
      '<table width="100%" border="1"><tr><td bgcolor="#006666"><font color="#ffffff"><b>',
      esc(s.title),
      '</b></font></td></tr><tr><td>Posted by ',
      esc(s.author), ' [', esc(s.topic), '] (Score:', s.score, ', ', s.comments,
      ' comments)</td></tr><tr><td>',
      esc(s.body),
      '</td></tr></table>'
    );
  }
  parts.push('</body></html>');
  return parts.join('');
}

const HEALTH_BUF = Buffer.from('{"status":"ok","stories":25}');

const server = http.createServer((req, res) => {
  const p = req.url || '/';
  if (p === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': HEALTH_BUF.length, Connection: 'keep-alive' });
    res.end(HEALTH_BUF);
  } else if (p === '/') {
    const body = Buffer.from(renderHome(), 'utf8');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': body.length, Connection: 'keep-alive' });
    res.end(body);
  } else if (p === '/api/stories') {
    const body = Buffer.from(JSON.stringify({ stories: STORIES }), 'utf8');
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length, Connection: 'keep-alive' });
    res.end(body);
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain', 'Content-Length': 9, Connection: 'keep-alive' });
    res.end('Not Found');
  }
});
server.keepAliveTimeout = 60000;
server.on('connection', (s) => s.setNoDelay(true));
server.listen(port, host, () => {
  process.stdout.write(`READY http://${host}:${server.address().port}\n`);
});
