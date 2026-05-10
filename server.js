const http = require('http');
const fs = require('fs');
const path = require('path');

const publicRoot = __dirname;
const dbPath = path.join(__dirname, 'db.json');
const port = process.env.PORT || 3000;

const mimeTypes = {
  '.html': 'text/html',
  '.css': 'text/css',
  '.js': 'application/javascript',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
};

const defaultDB = {
  logs: [],
  blacklist: [],
  metrics: {
    total: 0,
    attacks: 0,
    blocked: 0,
    threats: [],
    ips: 0,
  },
  attackCounts: {},
};

function readDB() {
  try {
    if (!fs.existsSync(dbPath)) {
      writeDB(defaultDB);
      return defaultDB;
    }
    const raw = fs.readFileSync(dbPath, 'utf8');
    return JSON.parse(raw || JSON.stringify(defaultDB));
  } catch (err) {
    console.error('Unable to read database file:', err);
    return JSON.parse(JSON.stringify(defaultDB));
  }
}

function writeDB(data) {
  try {
    fs.writeFileSync(dbPath, JSON.stringify(data, null, 2), 'utf8');
  } catch (err) {
    console.error('Unable to write database file:', err);
  }
}

function sendJSON(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendFile(res, filePath) {
  fs.readFile(filePath, (err, content) => {
    if (err) {
      sendJSON(res, 500, { error: 'Unable to read file' });
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    const type = mimeTypes[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type });
    res.end(content);
  });
}

function parseBody(req, callback) {
  const chunks = [];
  req.on('data', chunk => chunks.push(chunk));
  req.on('end', () => {
    const rawBody = Buffer.concat(chunks).toString('utf8');
    if (!rawBody) return callback(null, null);
    try {
      callback(null, JSON.parse(rawBody));
    } catch (err) {
      callback(err);
    }
  });
}

function normalizeEntry(entry) {
  return {
    time: String(entry.time || new Date().toLocaleTimeString('en', { hour12: false })),
    ip: String(entry.ip || '0.0.0.0'),
    method: String(entry.method || 'GET'),
    payload: String(entry.payload || ''),
    attack: String(entry.attack || '—'),
    sev: String(entry.sev || 'Safe'),
    status: String(entry.status || 'allowed'),
    fix: entry.fix ? String(entry.fix) : null,
  };
}

function refreshMetrics(db) {
  const threats = new Set();
  const counts = {};
  db.metrics.total = db.logs.length;
  db.metrics.attacks = 0;
  db.metrics.blocked = 0;
  db.attackCounts = {};

  db.logs.forEach(entry => {
    if (entry.attack && entry.attack !== '—') {
      threats.add(entry.ip);
      db.metrics.attacks += 1;
      db.attackCounts[entry.attack] = (db.attackCounts[entry.attack] || 0) + 1;
    }
    if (entry.status === 'blocked') {
      db.metrics.blocked += 1;
    }
  });

  db.metrics.threats = [...threats];
  db.metrics.ips = db.blacklist.length;
}

function handleApi(req, res) {
  const method = req.method;
  const url = req.url.replace(/\?.*$/, '');
  const db = readDB();

  if (method === 'GET' && url === '/api/data') {
    return sendJSON(res, 200, db);
  }

  if (method === 'GET' && url === '/api/logs') {
    return sendJSON(res, 200, { logs: db.logs });
  }

  if (method === 'POST' && url === '/api/logs') {
    return parseBody(req, (err, payload) => {
      if (err || !payload) {
        return sendJSON(res, 400, { error: 'Invalid JSON body' });
      }
      const entry = normalizeEntry(payload);
      db.logs.unshift(entry);
      if (db.logs.length > 500) db.logs.length = 500;

      if (entry.status === 'blocked' && !db.blacklist.some(item => item.ip === entry.ip)) {
        db.blacklist.push({ ip: entry.ip, time: entry.time, reason: entry.attack });
      }
      refreshMetrics(db);
      writeDB(db);
      return sendJSON(res, 201, { success: true });
    });
  }

  if (method === 'POST' && url === '/api/clear') {
    writeDB(JSON.parse(JSON.stringify(defaultDB)));
    return sendJSON(res, 204, null);
  }

  return sendJSON(res, 404, { error: 'API route not found' });
}

function serveStatic(req, res) {
  const requestedUrl = req.url.split('?')[0];
  let filePath = requestedUrl === '/' ? path.join(publicRoot, 'index.html') : path.join(publicRoot, decodeURIComponent(requestedUrl));
  filePath = path.normalize(filePath);

  if (!filePath.startsWith(publicRoot)) {
    return sendJSON(res, 403, { error: 'Forbidden' });
  }

  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    return sendFile(res, filePath);
  }

  const fallbackHtml = path.join(publicRoot, 'index.html');
  if (fs.existsSync(fallbackHtml)) {
    return sendFile(res, fallbackHtml);
  }

  return sendJSON(res, 404, { error: 'Not found' });
}

const server = http.createServer((req, res) => {
  if (req.url && req.url.startsWith('/api/')) {
    return handleApi(req, res);
  }
  return serveStatic(req, res);
});

server.listen(port, () => {
  console.log(`IDPS demo server running at http://localhost:${port}`);
});
