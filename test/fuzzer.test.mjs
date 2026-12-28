import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { fuzzTarget } from '../fuzzer.mjs';

function startServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      resolve({ srv, url: `http://127.0.0.1:${port}` });
    });
  });
}

describe('blade-sla-fuzzer', () => {
  it('catches HTTP 500 typeof-null crash on OpenAPI POST route', async () => {
    const { srv, url } = await startServer((req, res) => {
      if (req.url === '/openapi.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ paths: { '/api/echo': { post: {} } } }));
      }
      if (req.url === '/api/echo' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          try {
            const body = JSON.parse(raw);
            if (typeof body !== 'object') {
              res.writeHead(400);
              return res.end('bad');
            }
            // Intentional typeof null bug!
            const x = body.foo;
            res.writeHead(200);
            res.end(JSON.stringify({ x }));
          } catch (e) {
            res.writeHead(e instanceof SyntaxError ? 400 : 500);
            res.end(String(e));
          }
        });
        return;
      }
      res.writeHead(req.url === '/nonexistent-404-probe' ? 404 : 200);
      res.end('ok');
    });

    try {
      const report = await fuzzTarget(url);
      assert.equal(report.passed_zero_5xx, false);
      assert.ok(report.crashes_5xx >= 1);
      const nullCase = report.results.find((r) => r.check === 'POST /api/echo (null)');
      assert.equal(nullCase.status, 500);
    } finally {
      srv.close();
    }
  });

  it('passes a fail-closed server with zero 5xx crashes', async () => {
    const { srv, url } = await startServer((req, res) => {
      if (req.url === '/openapi.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ paths: { '/api/safe': { post: {} } } }));
      }
      if (req.url === '/' && req.method === 'POST') {
        res.writeHead(405);
        return res.end('method not allowed');
      }
      if (req.url === '/api/safe' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          let body;
          try {
            body = JSON.parse(raw);
          } catch {
            res.writeHead(400);
            return res.end('bad json');
          }
          if (!body || typeof body !== 'object' || Array.isArray(body)) {
            res.writeHead(400);
            return res.end('invalid object');
          }
          res.writeHead(200);
          res.end('{"ok":true}');
        });
        return;
      }
      res.writeHead(req.url === '/nonexistent-404-probe' ? 404 : 200);
      res.end('ok');
    });

    try {
      const report = await fuzzTarget(url);
      assert.equal(report.passed_zero_5xx, true);
      assert.equal(report.crashes_5xx, 0);
    } finally {
      srv.close();
    }
  });
});
