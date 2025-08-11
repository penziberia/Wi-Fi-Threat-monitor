from flask import Flask, request, jsonify, render_template
import json, os, smtplib, sqlite3
from email.mime.text import MIMEText
from datetime import datetime
import scanner  # scanner.py must exist with required methods

app = Flask(__name__)

# === Email Config ===
EMAIL_SENDER = 'natasha.kaberia@strathmore.edu'
EMAIL_PASSWORD = 'zzxs uqty iwjb aqdy'
SMTP_SERVER = 'smtp.gmail.com'
SMTP_PORT = 587

# === JSON Files ===
USER_EMAILS_FILE = 'user_emails.json'
WHITELIST_FILE = 'whitelist.json'
BLACKLIST_FILE = 'blacklist.json'


DB_FILE = 'scan_history.db'

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT,
                mac TEXT,
                risk TEXT,
                ports TEXT,
                timestamp TEXT
            )
        ''')
init_db()

# Create files if missing
for file in [USER_EMAILS_FILE, WHITELIST_FILE, BLACKLIST_FILE]:
    if not os.path.exists(file):
        with open(file, 'w') as f:
            json.dump([], f)

def load_json(file):
    with open(file) as f:
        return json.load(f)

def save_json(file, data):
    with open(file, 'w') as f:
        json.dump(data, f, indent=2)

def get_user_email(ip):
    users = load_json(USER_EMAILS_FILE)
    for user in users:
        if user['ip'] == ip:
            return user['email']
    return None

def assess_risk(open_ports):
    if any(p in [22, 23, 3389, 445] for p in open_ports):
        return 'High'
    elif len(open_ports) > 0:
        return 'Medium'
    else:
        return 'Low'

def send_email_alert(to_email, device):
    subject = " High Risk Device Detected"
    body = f"""A high risk device was found on your network:\n\nIP: {device['ip']}\nMAC: {device['mac']}\nPorts: {device['open_ports']}\nRisk: {device['risk']}\n"""
    msg = MIMEText(body)
    msg['From'] = EMAIL_SENDER
    msg['To'] = to_email
    msg['Subject'] = subject

    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
        server.starttls()
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.send_message(msg)
        print(f"Alert sent to {to_email} for {device['ip']}")
@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/register', methods=['POST'])
def register():
    email = request.json.get('email')
    ip = request.remote_addr
    users = load_json(USER_EMAILS_FILE)
    if not any(u['ip'] == ip for u in users):
        users.append({'ip': ip, 'email': email})
        save_json(USER_EMAILS_FILE, users)
    return jsonify({"status": "ok"})

@app.route('/scan', methods=['POST'])
def scan():
    ip = request.remote_addr
    email = get_user_email(ip)
    if not email:
        return jsonify({"error": "Email not registered"}), 400

    subnet = scanner.get_local_subnet()
    devices = scanner.scan_network(subnet)
    whitelist = load_json(WHITELIST_FILE)
    blacklist = load_json(BLACKLIST_FILE)

    results = []
    for d in devices:
        d['open_ports'] = scanner.scan_ports(d['ip'], scanner.DANGEROUS_PORTS)
        d['risk'] = assess_risk(d['open_ports'])

        # Save to database
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute('''
                INSERT INTO scan_logs (ip, mac, risk, ports, timestamp)
                VALUES (?, ?, ?, ?, ?)
            ''', (d['ip'], d['mac'], d['risk'], ','.join(map(str, d['open_ports'])), datetime.now().isoformat()))

        if d['mac'] not in [x['mac'] for x in whitelist + blacklist]:
            results.append(d)
            if d['risk'] == 'High':
                send_email_alert(email, d)
    return jsonify(results)

@app.route('/whitelist', methods=['POST'])
def add_to_whitelist():
    item = request.json
    whitelist = load_json(WHITELIST_FILE)
    if all(i['mac'] != item['mac'] for i in whitelist):
        whitelist.append(item)
        save_json(WHITELIST_FILE, whitelist)
    return '', 204

@app.route('/blacklist', methods=['POST'])
def add_to_blacklist():
    item = request.json
    blacklist = load_json(BLACKLIST_FILE)
    if all(i['mac'] != item['mac'] for i in blacklist):
        blacklist.append(item)
        save_json(BLACKLIST_FILE, blacklist)
    return '', 204

@app.route('/remove', methods=['POST'])
def remove_from_lists():
    item = request.json
    for list_file in [WHITELIST_FILE, BLACKLIST_FILE]:
        data = load_json(list_file)
        updated = [d for d in data if d['mac'] != item['mac']]
        save_json(list_file, updated)
    return '', 204

@app.route('/lists')
def get_lists():
    return jsonify({
        'whitelist': load_json(WHITELIST_FILE),
        'blacklist': load_json(BLACKLIST_FILE)
    })

@app.route('/history')
def history():
    with sqlite3.connect(DB_FILE) as conn:
        logs = conn.execute('SELECT ip, mac, risk, ports, timestamp FROM scan_logs ORDER BY timestamp DESC').fetchall()
    return render_template('history.html', logs=logs)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0')
