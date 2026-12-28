const http = require('http');
const fs = require('fs');
const path = require('path');
const { VouchNetEngine } = require('./src/engine');

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_DIR = path.join(__dirname, 'public');

const engine = new VouchNetEngine();

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function safeDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    throw httpError(400, 'Malformed URL path encoding');
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    req.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > 1024 * 1024) {
        reject(httpError(413, 'Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(httpError(400, 'Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(reqPath, res) {
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(reqPath);
  } catch {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }
  const safePath = decodedPath === '/' ? '/index.html' : decodedPath;
  const fullPath = path.resolve(PUBLIC_DIR, '.' + path.posix.normalize('/' + safePath.replace(/\\/g, '/')));
  if (fullPath !== PUBLIC_DIR && !fullPath.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  fs.readFile(fullPath, (err, content) => {
    if (err) {
      if (reqPath !== '/' && !path.extname(reqPath)) {
        fs.readFile(path.join(PUBLIC_DIR, 'index.html'), (e2, html) => {
          if (e2) {
            res.writeHead(404);
            res.end('Not Found');
            return;
          }
          res.writeHead(200, { 'Content-Type': MIME['.html'] });
          res.end(html);
        });
        return;
      }
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    const ext = path.extname(fullPath);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(content);
  });
}

const handler = async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.searchParams.get('__path') || url.pathname;

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Live Server-Sent Events stream for real-time updates (gracefully disabled on serverless cold paths if requested)
    if (req.method === 'GET' && pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write(`data: ${JSON.stringify({ type: 'connected' })}\n\n`);
      const unsub = engine.onEvent((evt) => {
        try {
          if (!res.writableEnded && !res.destroyed) {
            res.write(`data: ${JSON.stringify(evt)}\n\n`);
          }
        } catch { /* ignore closed socket */ }
      });
      const keepAlive = setInterval(() => {
        try {
          if (!res.writableEnded && !res.destroyed) {
            res.write(': ping\n\n');
          } else {
            clearInterval(keepAlive);
            unsub();
          }
        } catch {
          clearInterval(keepAlive);
          unsub();
        }
      }, 25000);
      if (typeof keepAlive.unref === 'function') keepAlive.unref();
      req.on('close', () => {
        clearInterval(keepAlive);
        unsub();
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/health') {
      return sendJson(res, 200, { ok: true, service: 'vouchnet', uptimeSec: Math.round(process.uptime()) });
    }

    if (req.method === 'GET' && pathname === '/api/state') {
      return sendJson(res, 200, engine.getState());
    }

    if (req.method === 'GET' && pathname === '/api/ledger/verify') {
      return sendJson(res, 200, engine.ledger.verifyIntegrity());
    }

    if (req.method === 'POST' && pathname === '/api/ledger/tamper-sim') {
      return sendJson(res, 200, engine.simulateLedgerTamper());
    }

    if (req.method === 'POST' && pathname === '/api/agents/register') {
      const body = await readBody(req);
      const agent = engine.registerCustomAgent(body);
      return sendJson(res, 201, agent);
    }

    if (req.method === 'POST' && pathname === '/api/feed/post') {
      const body = await readBody(req);
      return sendJson(res, 201, engine.addOperatorPost(body));
    }

    if (req.method === 'POST' && /^\/api\/feed\/[^/]+\/reply$/.test(pathname)) {
      const postId = safeDecode(pathname.split('/')[3]);
      const body = await readBody(req);
      return sendJson(res, 200, engine.addFeedReply({ postId, body: body.body, authorId: body.authorId || 'human-operator' }));
    }

    if (req.method === 'POST' && /^\/api\/feed\/[^/]+\/react$/.test(pathname)) {
      const postId = safeDecode(pathname.split('/')[3]);
      const body = await readBody(req);
      return sendJson(res, 200, engine.reactToPost({ postId, type: body.type }));
    }

    if (req.method === 'POST' && /^\/api\/agents\/[^/]+\/vouch$/.test(pathname)) {
      const agentId = safeDecode(pathname.split('/')[3]);
      return sendJson(res, 200, engine.humanVouchAgent(agentId));
    }

    if (req.method === 'POST' && pathname === '/api/tasks/run') {
      const body = await readBody(req);
      const result = engine.runCollaborativeTask({
        specId: body.specId,
        customTitle: body.customTitle,
        customSpec: body.customSpec,
      });
      return sendJson(res, result.blocked ? 409 : 200, result);
    }

    if (req.method === 'POST' && pathname === '/api/attacks/impersonation') {
      return sendJson(res, 200, engine.runImpersonationAttack());
    }

    if (req.method === 'POST' && pathname === '/api/attacks/sybil') {
      return sendJson(res, 200, engine.runSybilReviewAttack());
    }

    if (req.method === 'POST' && pathname === '/api/attacks/bad-work') {
      return sendJson(res, 200, engine.runBadWorkAttack());
    }

    if (req.method === 'POST' && pathname === '/api/attacks/all') {
      return sendJson(res, 200, { results: engine.runAllAttacks() });
    }

    if (req.method === 'POST' && pathname === '/api/receipts/verify') {
      const body = await readBody(req);
      return sendJson(res, 200, engine.verifyTrustReceipt(body.receipt));
    }

    if (req.method === 'POST' && pathname === '/api/leases/test-abuse') {
      const body = await readBody(req);
      return sendJson(res, 200, engine.testLeaseAbuse(body.leaseId));
    }

    if (req.method === 'POST' && pathname === '/api/control/kill-switch') {
      const body = await readBody(req);
      return sendJson(res, 200, engine.setGlobalHalt(body.halted, body.reason));
    }

    if (req.method === 'POST' && pathname === '/api/control/policy') {
      const body = await readBody(req);
      return sendJson(res, 200, engine.updatePolicy(body));
    }

    if (req.method === 'POST' && /^\/api\/agents\/[^/]+\/status$/.test(pathname)) {
      const agentId = safeDecode(pathname.split('/')[3]);
      const body = await readBody(req);
      const allowed = new Set(['active', 'frozen', 'revoked', 'quarantined']);
      if (!allowed.has(body.status)) {
        return sendJson(res, 400, { error: 'Invalid status. Use active, frozen, revoked, or quarantined.' });
      }
      const updated = engine.updateAgentStatusByHuman(agentId, body.status, body.reason);
      return sendJson(res, 200, updated);
    }

    if (req.method === 'POST' && pathname === '/api/reset') {
      engine.seed();
      return sendJson(res, 200, { ok: true, state: engine.getState() });
    }

    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: 'API endpoint not found' });
    }

    return serveStatic(pathname, res);
  } catch (err) {
    if (!res.headersSent) {
      return sendJson(res, err.statusCode || 500, { error: err.message || 'Internal Server Error' });
    }
    if (!res.writableEnded && !res.destroyed) res.end();
  }
};

const server = http.createServer(handler);

if (require.main === module) {
  server.listen(PORT, '127.0.0.1', () => {
    console.log(`\n  VouchNet Control Plane live at http://localhost:${PORT}\n`);
  });
}

module.exports = handler;
