import json
import os
import sqlite3
import uuid
from datetime import datetime
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, jsonify, request, send_file, send_from_directory
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Spacer, Table, TableStyle, Paragraph

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / 'idps.db'
DATA_PATH = BASE_DIR / 'db.json'

app = Flask(__name__, static_folder=str(BASE_DIR), static_url_path='')

DEFAULT_SCAN_MAP = {
    'sql-injection': {
        'attack': 'SQL Injection',
        'sev': 'Critical',
        'status': 'blocked',
        'fix': 'Use parameterized queries & prepared statements',
    },
    'xss': {
        'attack': 'XSS',
        'sev': 'High',
        'status': 'sanitized',
        'fix': 'Escape HTML output; implement Content-Security-Policy',
    },
    'command-injection': {
        'attack': 'Command Injection',
        'sev': 'Critical',
        'status': 'blocked',
        'fix': 'Sanitize inputs; avoid shell execution entirely',
    },
    'path-traversal': {
        'attack': 'Path Traversal',
        'sev': 'High',
        'status': 'blocked',
        'fix': 'Canonicalize paths; reject traversal sequences',
    },
}


def get_connection():
    conn = sqlite3.connect(str(DB_PATH), detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    return conn


def row_to_dict(row):
    return {key: row[key] for key in row.keys()}


def parse_json():
    return request.get_json(silent=True) or {}


def get_metadata(conn, key, default=None):
    row = conn.execute('SELECT value FROM metadata WHERE key = ?', (key,)).fetchone()
    return row['value'] if row else default


def set_metadata(conn, key, value):
    conn.execute(
        'INSERT OR REPLACE INTO metadata(key, value) VALUES (?, ?)',
        (key, str(value)),
    )
    conn.commit()


def build_metrics(conn):
    cur = conn.cursor()
    total = cur.execute('SELECT COUNT(*) FROM logs').fetchone()[0]
    attacks = cur.execute("SELECT COUNT(*) FROM logs WHERE attack IS NOT NULL AND attack != '—' AND attack != ''").fetchone()[0]
    blocked = cur.execute("SELECT COUNT(*) FROM logs WHERE status = 'blocked'").fetchone()[0]
    threats = [row['ip'] for row in cur.execute("SELECT DISTINCT ip FROM logs WHERE attack IS NOT NULL AND attack != '—' AND attack != ''").fetchall()]
    blacklist_count = cur.execute('SELECT COUNT(*) FROM blacklist').fetchone()[0]
    attack_counts = {
        row['attack']: row['count']
        for row in cur.execute("SELECT attack, COUNT(*) AS count FROM logs WHERE attack IS NOT NULL AND attack != '—' AND attack != '' GROUP BY attack")
    }
    return {
        'total': total,
        'attacks': attacks,
        'blocked': blocked,
        'threats': threats,
        'ips': blacklist_count,
    }, attack_counts


def list_table(conn, table, columns=None, where_clause=None, params=()):
    columns_clause = ', '.join(columns or ['*'])
    query = f'SELECT {columns_clause} FROM {table}'
    if where_clause:
        query += ' ' + where_clause
    return [row_to_dict(row) for row in conn.execute(query, params).fetchall()]


def normalize_entry(payload):
    return {
        'id': str(uuid.uuid4()),
        'time': payload.get('time') or datetime.now().strftime('%H:%M:%S'),
        'ip': str(payload.get('ip', '0.0.0.0')),
        'method': str(payload.get('method', 'GET')),
        'payload': str(payload.get('payload', '')),
        'attack': str(payload.get('attack', '—')),
        'sev': str(payload.get('sev', 'Safe')),
        'status': str(payload.get('status', 'allowed')),
        'fix': payload.get('fix'),
    }


def insert_log(conn, payload):
    entry = normalize_entry(payload)
    conn.execute(
        '''INSERT INTO logs (id, time, ip, method, payload, attack, sev, status, fix)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (entry['id'], entry['time'], entry['ip'], entry['method'], entry['payload'], entry['attack'], entry['sev'], entry['status'], entry['fix']),
    )
    if entry['status'] == 'blocked':
        conn.execute(
            'INSERT OR IGNORE INTO blacklist(ip, time, reason) VALUES (?, ?, ?)',
            (entry['ip'], entry['time'], entry['attack']),
        )
    conn.commit()
    return entry


def get_export_filename():
    return f'idps_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'


def create_pdf(metrics, logs):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=32, rightMargin=32, topMargin=32, bottomMargin=32)
    styles = getSampleStyleSheet()
    body_style = ParagraphStyle('Body', parent=styles['Normal'], leading=14, spaceAfter=8)

    items = [Paragraph('IDPS Export Report', styles['Title']), Spacer(1, 12)]
    items.append(Paragraph(f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', body_style))
    items.append(Spacer(1, 16))

    summary_data = [
        ['Metric', 'Value'],
        ['Total Requests', metrics['total']],
        ['Attacks Detected', metrics['attacks']],
        ['Requests Blocked', metrics['blocked']],
        ['Active Threats', len(metrics['threats'])],
        ['Blacklisted IPs', metrics['ips']],
    ]
    summary_table = Table(summary_data, colWidths=[220, 120])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2563eb')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('ALIGN', (1, 1), (-1, -1), 'RIGHT'),
        ('INNERGRID', (0, 0), (-1, -1), 0.25, colors.grey),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    items.append(summary_table)
    items.append(Spacer(1, 18))

    if logs:
        log_table_data = [[
            'Time', 'IP', 'Method', 'Attack', 'Severity', 'Status', 'Payload'
        ]] + [
            [
                entry['time'],
                entry['ip'],
                entry['method'],
                entry['attack'],
                entry['sev'],
                entry['status'],
                entry['payload'][:50] + ('...' if len(entry['payload']) > 50 else ''),
            ]
            for entry in logs
        ]

        log_table = Table(log_table_data, colWidths=[55, 70, 55, 80, 45, 55, 130])
        log_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2563eb')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('INNERGRID', (0, 0), (-1, -1), 0.25, colors.grey),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        items.append(log_table)
    else:
        items.append(Paragraph('No log entries available for export.', body_style))

    doc.build(items)
    buffer.seek(0)
    return buffer


def seed_data(conn):
    if not DATA_PATH.exists():
        return
    with open(DATA_PATH, 'r', encoding='utf-8') as handle:
        data = json.load(handle)

    devices = data.get('devices', [])
    actions = data.get('actions', [])
    logs = data.get('logs', [])
    users = data.get('users', [])

    for device in devices:
        conn.execute(
            'INSERT OR IGNORE INTO devices(id, name, status, ip) VALUES (?, ?, ?, ?)',
            (device.get('id', str(uuid.uuid4())), device.get('name', ''), device.get('status', ''), device.get('ip', '')),
        )

    for action in actions:
        conn.execute(
            'INSERT OR IGNORE INTO actions(id, time, action, detail) VALUES (?, ?, ?, ?)',
            (str(uuid.uuid4()), action.get('time', ''), action.get('action', ''), action.get('detail', '')),
        )

    for user in users:
        conn.execute(
            'INSERT OR IGNORE INTO users(id, name, email, password, created_at) VALUES (?, ?, ?, ?, ?)',
            (user.get('id', str(uuid.uuid4())), user.get('name', ''), user.get('email', ''), user.get('password', ''), user.get('createdAt', datetime.now().isoformat())),
        )

    for entry in logs:
        insert_log(conn, entry)

    set_metadata(conn, 'scan_active', 'false')


def init_db():
    if DB_PATH.exists():
        return
    conn = get_connection()
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL
        )''',
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS logs (
            id TEXT PRIMARY KEY,
            time TEXT,
            ip TEXT,
            method TEXT,
            payload TEXT,
            attack TEXT,
            sev TEXT,
            status TEXT,
            fix TEXT
        )''',
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS blacklist (
            ip TEXT PRIMARY KEY,
            time TEXT,
            reason TEXT
        )''',
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            name TEXT,
            status TEXT,
            ip TEXT
        )''',
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS actions (
            id TEXT PRIMARY KEY,
            time TEXT,
            action TEXT,
            detail TEXT
        )''',
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT
        )''',
    )
    conn.commit()
    seed_data(conn)
    conn.close()


@app.route('/', defaults={'path': 'index.html'})
@app.route('/<path:path>')
def serve_static(path):
    target = BASE_DIR / path
    if target.exists() and target.is_file():
        return send_from_directory(str(BASE_DIR), path)
    return send_from_directory(str(BASE_DIR), 'index.html')


@app.route('/api/v1/data', methods=['GET'])
def api_data():
    conn = get_connection()
    state = {
        'logs': list_table(conn, 'logs', where_clause='ORDER BY rowid DESC LIMIT 500'),
        'blacklist': list_table(conn, 'blacklist'),
        'devices': list_table(conn, 'devices'),
        'actions': list_table(conn, 'actions'),
    }
    metrics, attack_counts = build_metrics(conn)
    state['metrics'] = metrics
    state['attackCounts'] = attack_counts
    conn.close()
    return jsonify(state)


@app.route('/api/v1/logs', methods=['GET', 'POST'])
def api_logs():
    conn = get_connection()
    if request.method == 'POST':
        payload = parse_json()
        if not payload:
            conn.close()
            return jsonify({'error': 'Missing request body'}), 400
        entry = insert_log(conn, payload)
        conn.close()
        return jsonify({'success': True, 'entry': entry}), 201

    logs = list_table(conn, 'logs', where_clause='ORDER BY rowid DESC LIMIT 500')
    conn.close()
    return jsonify({'logs': logs})


@app.route('/api/v1/register', methods=['POST'])
def api_register():
    payload = parse_json()
    if not payload or not payload.get('email') or not payload.get('password') or not payload.get('name'):
        return jsonify({'error': 'Missing registration fields'}), 400

    conn = get_connection()
    existing = conn.execute('SELECT 1 FROM users WHERE email = ?', (payload['email'],)).fetchone()
    if existing:
        conn.close()
        return jsonify({'error': 'User already exists'}), 409

    conn.execute(
        'INSERT INTO users(id, name, email, password, created_at) VALUES (?, ?, ?, ?, ?)',
        (str(uuid.uuid4()), payload['name'], payload['email'], payload['password'], datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    return jsonify({'success': True, 'user': {'name': payload['name'], 'email': payload['email']}}), 201


@app.route('/api/v1/login', methods=['POST'])
def api_login():
    payload = parse_json()
    if not payload or not payload.get('email') or not payload.get('password'):
        return jsonify({'error': 'Missing login fields'}), 400

    conn = get_connection()
    user = conn.execute('SELECT name, email FROM users WHERE email = ? AND password = ?', (payload['email'], payload['password'])).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401
    return jsonify({'success': True, 'user': row_to_dict(user)})


@app.route('/api/v1/logout', methods=['POST'])
def api_logout():
    return jsonify({'success': True})


@app.route('/api/v1/dashboard', methods=['GET'])
def api_dashboard():
    conn = get_connection()
    metrics, attack_counts = build_metrics(conn)
    blacklist = list_table(conn, 'blacklist')
    conn.close()
    return jsonify({'status': 'dashboard-ready', 'metrics': metrics, 'attackCounts': attack_counts, 'blacklist': blacklist})


@app.route('/api/v1/devices', methods=['GET'])
def api_devices():
    conn = get_connection()
    devices = list_table(conn, 'devices')
    conn.close()
    return jsonify({'devices': devices})


@app.route('/api/v1/alerts', methods=['GET'])
def api_alerts():
    conn = get_connection()
    alerts = [entry for entry in list_table(conn, 'logs', where_clause="WHERE attack IS NOT NULL AND attack != '—' ORDER BY rowid DESC LIMIT 200")] 
    conn.close()
    return jsonify({'alerts': alerts})


@app.route('/api/v1/actions', methods=['GET'])
def api_actions():
    conn = get_connection()
    actions = list_table(conn, 'actions', where_clause='ORDER BY rowid DESC LIMIT 50')
    conn.close()
    return jsonify({'actions': actions})


@app.route('/api/v1/start-scan', methods=['POST'])
def api_start_scan():
    conn = get_connection()
    set_metadata(conn, 'scan_active', 'true')
    conn.execute('INSERT INTO actions(id, time, action, detail) VALUES (?, ?, ?, ?)',
                 (str(uuid.uuid4()), datetime.now().strftime('%H:%M:%S'), 'Start scan', 'Intrusion detection scan started'))
    conn.commit()
    conn.close()
    return jsonify({'success': True, 'scanActive': True})


@app.route('/api/v1/stop-scan', methods=['POST'])
def api_stop_scan():
    conn = get_connection()
    set_metadata(conn, 'scan_active', 'false')
    conn.execute('INSERT INTO actions(id, time, action, detail) VALUES (?, ?, ?, ?)',
                 (str(uuid.uuid4()), datetime.now().strftime('%H:%M:%S'), 'Stop scan', 'Intrusion detection scan stopped'))
    conn.commit()
    conn.close()
    return jsonify({'success': True, 'scanActive': False})


@app.route('/api/v1/scan/<scan_type>', methods=['POST'])
def api_scan(scan_type):
    config = DEFAULT_SCAN_MAP.get(scan_type, {
        'attack': scan_type.replace('-', ' ').title(),
        'sev': 'High',
        'status': 'blocked',
        'fix': 'Review input handling and firewall rules',
    })
    conn = get_connection()
    log = insert_log(conn, {
        'ip': '203.0.113.5',
        'method': 'POST',
        'payload': f'{config["attack"]} simulation',
        'attack': config['attack'],
        'sev': config['sev'],
        'status': config['status'],
        'fix': config['fix'],
    })
    conn.close()
    return jsonify({'success': True, 'simulation': log})


@app.route('/api/v1/block-ip', methods=['POST'])
def api_block_ip():
    payload = parse_json()
    ip = payload.get('ip')
    if not ip:
        return jsonify({'error': 'Missing IP address'}), 400
    conn = get_connection()
    conn.execute('INSERT OR IGNORE INTO blacklist(ip, time, reason) VALUES (?, ?, ?)',
                 (ip, datetime.now().strftime('%H:%M:%S'), payload.get('reason', 'manual block')))
    conn.commit()
    conn.close()
    return jsonify({'success': True})


@app.route('/api/v1/blacklist', methods=['GET'])
def api_blacklist():
    conn = get_connection()
    blacklist = list_table(conn, 'blacklist', where_clause='ORDER BY ip')
    conn.close()
    return jsonify({'blacklist': blacklist})


@app.route('/api/v1/request-monitor', methods=['GET'])
def api_request_monitor():
    conn = get_connection()
    recent_requests = list_table(conn, 'logs', where_clause='ORDER BY rowid DESC LIMIT 20')
    metrics, _ = build_metrics(conn)
    conn.close()
    return jsonify({'recentRequests': recent_requests, 'metrics': metrics})


@app.route('/api/v1/attack-simulation', methods=['POST'])
def api_attack_simulation():
    payload = parse_json()
    if not payload or not payload.get('type'):
        return jsonify({'error': 'Missing simulation type'}), 400
    conn = get_connection()
    log = insert_log(conn, {
        'ip': payload.get('ip', '203.0.113.5'),
        'method': payload.get('method', 'POST'),
        'payload': payload.get('payload', f"{payload['type']} attack simulation"),
        'attack': payload.get('type'),
        'sev': payload.get('sev', 'High'),
        'status': payload.get('status', 'blocked'),
        'fix': payload.get('fix', 'Simulated incident response applied'),
    })
    conn.close()
    return jsonify({'success': True, 'simulation': log})


@app.route('/api/v1/export-report', methods=['GET'])
def api_export_report():
    conn = get_connection()
    metrics, _ = build_metrics(conn)
    logs = list_table(conn, 'logs', where_clause='ORDER BY rowid DESC LIMIT 50')
    conn.close()
    pdf_buffer = create_pdf(metrics, logs)
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=get_export_filename(),
    )


@app.route('/api/v1/system-status', methods=['GET'])
def api_system_status():
    conn = get_connection()
    metrics, _ = build_metrics(conn)
    scan_active = get_metadata(conn, 'scan_active', 'false') == 'true'
    device_count = conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
    conn.close()
    return jsonify({
        'status': 'online',
        'scanActive': scan_active,
        'totalRequests': metrics['total'],
        'attacksDetected': metrics['attacks'],
        'blockedRequests': metrics['blocked'],
        'blacklistedIps': metrics['ips'],
        'deviceCount': device_count,
        'lastUpdated': datetime.now().isoformat(),
    })


@app.route('/api/v1/clear', methods=['POST'])
def api_clear():
    conn = get_connection()
    conn.execute('DELETE FROM logs')
    conn.execute('DELETE FROM blacklist')
    conn.execute('DELETE FROM devices')
    conn.execute('DELETE FROM actions')
    conn.execute('DELETE FROM users')
    conn.execute('DELETE FROM metadata')
    conn.commit()
    seed_data(conn)
    conn.close()
    return jsonify({'success': True}), 204


if __name__ == '__main__':
    init_db()
    use_ssl = os.environ.get('IDPS_USE_SSL', '0') == '1'
    if use_ssl:
        cert_path = os.environ.get('IDPS_SSL_CERT')
        key_path = os.environ.get('IDPS_SSL_KEY')
        if cert_path and key_path and os.path.exists(cert_path) and os.path.exists(key_path):
            print(f'Starting HTTPS server at https://localhost:5000 using provided certs')
            app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=True, ssl_context=(cert_path, key_path))
        else:
            print('IDPS_USE_SSL is enabled but valid IDPS_SSL_CERT/IDPS_SSL_KEY files were not found.')
            print('Starting HTTP server instead to avoid browser warnings.')
            app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=True)
    else:
        print('Starting HTTP server at http://localhost:5000')
        app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=True)
