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
  users: [],
  logs: [],
  blacklist: [],
  devices: [
    { id: 'dev-01', name: 'Firewall Gateway', status: 'online', ip: '192.168.1.1' },
    { id: 'dev-02', name: 'Web Server', status: 'online', ip: '192.168.1.42' },
    { id: 'dev-03', name: 'Database Cluster', status: 'degraded', ip: '192.168.1.55' },
  ],
  actions: [
    { time: new Date().toLocaleTimeString('en', { hour12: false }), action: 'WAF rule applied', detail: 'Blocked suspicious POST payloads' },
  ],
  scanActive: false,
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

function normalizeUser(payload) {
  return {
    id: String(payload.id || Date.now()),
    name: String(payload.name || ''),
    email: String(payload.email || ''),
    password: String(payload.password || ''),
    createdAt: new Date().toISOString(),
  };
}

function getSystemStatus(db) {
  return {
    status: 'online',
    scanActive: !!db.scanActive,
    totalRequests: db.metrics.total,
    attacksDetected: db.metrics.attacks,
    blockedRequests: db.metrics.blocked,
    blacklistedIps: db.blacklist.length,
    deviceCount: Array.isArray(db.devices) ? db.devices.length : 0,
    lastUpdated: new Date().toISOString(),
  };
}

const scanNames = {
  'sql-injection': 'SQL Injection',
  xss: 'Cross-Site Scripting',
  'command-injection': 'Command Injection',
  'path-traversal': 'Path Traversal',
};

function handleApi(req, res) {
  const method = req.method;
  const url = req.url.replace(/\?.*$/, '');
  const db = readDB();

  let route = url;
  if (url.startsWith('/api/v1/')) {
    route = url.slice('/api/v1'.length);
  } else if (url.startsWith('/api/')) {
    route = url.slice('/api'.length);
  }

  if (method === 'GET' && route === '/data') {
    return sendJSON(res, 200, db);
  }

  if (method === 'GET' && route === '/logs') {
    return sendJSON(res, 200, { logs: db.logs });
  }

  if (method === 'POST' && route === '/logs') {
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

  if (method === 'POST' && route === '/register') {
    return parseBody(req, (err, payload) => {
      if (err || !payload || !payload.email || !payload.password || !payload.name) {
        return sendJSON(res, 400, { error: 'Missing registration fields' });
      }
      if (db.users.some(user => user.email === payload.email)) {
        return sendJSON(res, 409, { error: 'User already exists' });
      }
      db.users.push(normalizeUser(payload));
      writeDB(db);
      return sendJSON(res, 201, { success: true, user: { name: payload.name, email: payload.email } });
    });
  }

  if (method === 'POST' && route === '/login') {
    return parseBody(req, (err, payload) => {
      if (err || !payload || !payload.email || !payload.password) {
        return sendJSON(res, 400, { error: 'Missing login fields' });
      }
      const user = db.users.find(u => u.email === payload.email && u.password === payload.password);
      if (!user) {
        return sendJSON(res, 401, { error: 'Invalid credentials' });
      }
      return sendJSON(res, 200, { success: true, user: { name: user.name, email: user.email } });
    });
  }

  if (method === 'POST' && route === '/logout') {
    return sendJSON(res, 200, { success: true });
  }

  if (method === 'GET' && route === '/dashboard') {
    return sendJSON(res, 200, {
      status: 'dashboard-ready',
      metrics: db.metrics,
      attackCounts: db.attackCounts,
      blacklist: db.blacklist,
    });
  }

  if (method === 'GET' && route === '/devices') {
    return sendJSON(res, 200, { devices: db.devices });
  }

  if (method === 'GET' && route === '/alerts') {
    const alerts = db.logs.filter(entry => entry.attack && entry.attack !== '—');
    return sendJSON(res, 200, { alerts });
  }

  if (method === 'GET' && route === '/actions') {
    return sendJSON(res, 200, { actions: db.actions });
  }

  if ((method === 'POST' && route === '/start-scan') || (method === 'POST' && route === '/stop-scan')) {
    db.scanActive = route === '/start-scan';
    writeDB(db);
    return sendJSON(res, 200, { success: true, scanActive: db.scanActive });
  }

  if (method === 'POST' && route.startsWith('/scan/')) {
    const scanName = route.slice('/scan/'.length);
    const scanLabel = scanNames[scanName] || scanName;
    const result = {
      scan: scanLabel,
      status: 'completed',
      findings: Math.floor(Math.random() * 4),
      vulnerabilities: [
        { name: scanLabel, severity: 'High', detail: `Detected suspicious ${scanLabel} pattern` },
      ],
    };
    return sendJSON(res, 200, result);
  }

  if (method === 'POST' && route === '/block-ip') {
    return parseBody(req, (err, payload) => {
      if (err || !payload || !payload.ip) {
        return sendJSON(res, 400, { error: 'Missing IP address' });
      }
      if (!db.blacklist.some(item => item.ip === payload.ip)) {
        db.blacklist.push({ ip: String(payload.ip), time: new Date().toLocaleTimeString('en', { hour12: false }), reason: payload.reason || 'manual block' });
      }
      refreshMetrics(db);
      writeDB(db);
      return sendJSON(res, 200, { success: true, blacklist: db.blacklist });
    });
  }

  if (method === 'GET' && route === '/blacklist') {
    return sendJSON(res, 200, { blacklist: db.blacklist });
  }

  if (method === 'GET' && route === '/request-monitor') {
    return sendJSON(res, 200, { recentRequests: db.logs.slice(0, 20), metrics: db.metrics });
  }

  if (method === 'POST' && route === '/attack-simulation') {
    return parseBody(req, (err, payload) => {
      if (err || !payload || !payload.type) {
        return sendJSON(res, 400, { error: 'Missing simulation type' });
      }
      const entry = normalizeEntry({
        time: new Date().toLocaleTimeString('en', { hour12: false }),
        ip: payload.ip || '203.0.113.5',
        method: payload.method || 'POST',
        payload: payload.payload || `${payload.type} simulation`,
        attack: payload.type,
        sev: payload.sev || 'High',
        status: payload.status || 'blocked',
        fix: payload.fix || 'Simulated incident response applied',
      });
      db.logs.unshift(entry);
      if (db.logs.length > 500) db.logs.length = 500;
      if (entry.status === 'blocked' && !db.blacklist.some(item => item.ip === entry.ip)) {
        db.blacklist.push({ ip: entry.ip, time: entry.time, reason: entry.attack });
      }
      refreshMetrics(db);
      writeDB(db);
      return sendJSON(res, 201, { success: true, simulation: entry });
    });
  }

  if (method === 'GET' && route === '/export-report') {
    return sendJSON(res, 200, {
      report: 'export-ready',
      generatedAt: new Date().toISOString(),
      summary: {
        totalRequests: db.metrics.total,
        attacks: db.metrics.attacks,
        blocked: db.metrics.blocked,
        blacklistedIps: db.blacklist.length,
      },
    });
  }

  if (method === 'GET' && route === '/system-status') {
    return sendJSON(res, 200, getSystemStatus(db));
  }

  if (method === 'POST' && route === '/clear') {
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

const apiRoutes = new Set([
  '/register', '/login', '/logout', '/dashboard', '/devices', '/logs', '/alerts', '/actions',
  '/start-scan', '/stop-scan', '/scan/sql-injection', '/scan/xss', '/scan/command-injection',
  '/scan/path-traversal', '/block-ip', '/blacklist', '/request-monitor', '/attack-simulation',
  '/export-report', '/system-status', '/clear', '/data'
]);

const apiPrefixes = ['/api/v1/', '/api/'];

const server = http.createServer((req, res) => {
  const url = req.url ? req.url.replace(/\?.*$/, '') : '';
  const usesApiPrefix = apiPrefixes.some(prefix => url.startsWith(prefix));
  if (req.url && (usesApiPrefix || apiRoutes.has(url))) {
    return handleApi(req, res);
  }
  return serveStatic(req, res);
});

server.listen(port, () => {
  console.log(`IDPS demo server running at http://localhost:${port}`);
});
