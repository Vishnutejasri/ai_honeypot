from flask import Flask, render_template, jsonify, request
import json
import os
from datetime import datetime

app = Flask(__name__)
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
app.config['TEMPLATES_AUTO_RELOAD'] = True

@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

@app.route('/')
def fake_login():
    return render_template('fake_login.html')

@app.route('/admin')
def admin_dashboard():
    return render_template('dashboard.html')

@app.route('/api/capture_login', methods=['POST'])
def capture_login():
    data = request.json
    ip = request.remote_addr
    
    log_entry = {
        'timestamp': datetime.now().isoformat(),
        'ip': ip,
        'username': data.get('username', ''),
        'password': data.get('password', ''),
        'method': data.get('method', 'form'),
        'type': data.get('type', 'credential_theft')
    }
    
    os.makedirs('logs', exist_ok=True)
    with open('logs/captured_credentials.json', 'a') as f:
        f.write(json.dumps(log_entry) + '\n')
    
    print(f"[!] CREDENTIAL CAPTURED from {ip}: {data.get('username')}")
    
    return jsonify({'status': 'captured'})

@app.route('/api/profiles')
def get_profiles():
    profiles = []
    if os.path.exists('logs/attacker_profiles.json'):
        with open('logs/attacker_profiles.json', 'r') as f:
            for line in f:
                try:
                    profiles.append(json.loads(line))
                except:
                    pass
    return jsonify(profiles[-50:])

@app.route('/api/captured_creds')
def get_captured_creds():
    creds = []
    if os.path.exists('logs/captured_credentials.json'):
        with open('logs/captured_credentials.json', 'r') as f:
            for line in f:
                try:
                    creds.append(json.loads(line))
                except:
                    pass
    return jsonify(creds[-50:])

@app.route('/api/stats')
def get_stats():
    profiles = []
    if os.path.exists('logs/attacker_profiles.json'):
        with open('logs/attacker_profiles.json', 'r') as f:
            for line in f:
                try:
                    profiles.append(json.loads(line))
                except:
                    pass
    
    creds = []
    if os.path.exists('logs/captured_credentials.json'):
        with open('logs/captured_credentials.json', 'r') as f:
            for line in f:
                try:
                    creds.append(json.loads(line))
                except:
                    pass
    
    unique_ips = len(set(p['ip'] for p in profiles))
    high_risk = sum(1 for p in profiles if p.get('risk_score', 0) >= 70)
    
    # Calculate attack trends
    services_targeted = {}
    ttps_detected = {}
    for p in profiles:
        for service in p.get('services', []):
            services_targeted[service] = services_targeted.get(service, 0) + 1
        for ttp in p.get('ttps', []):
            ttps_detected[ttp] = ttps_detected.get(ttp, 0) + 1
    
    return jsonify({
        'total_attacks': len(profiles),
        'unique_ips': unique_ips,
        'high_risk': high_risk,
        'total_credentials': len(creds),
        'services_targeted': services_targeted,
        'ttps_detected': ttps_detected,
        'recent_activity': len([p for p in profiles if (datetime.now() - datetime.fromisoformat(p.get('last_seen', p.get('timestamp', datetime.now().isoformat())))).seconds < 300])
    })

if __name__ == '__main__':
    print("\n[*] Honeypot Web Services Starting...")
    print("[*] Fake Login Page: http://localhost:8080")
    print("[*] Admin Dashboard: http://localhost:8080/admin")
    print("[*] Attackers will be redirected to fake login automatically\n")
    app.run(host='0.0.0.0', port=8080, debug=False)
