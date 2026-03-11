# 🛡️ Adaptive AI Honeypot System

Enterprise-grade honeypot deception system that adapts to attacker behavior in real-time.

## 🎯 Features

### 1. Dynamic Service Generation
Automatically spawns fake services when port scans are detected:
- MySQL (3306), SSH (22), FTP (21), HTTP (80), HTTPS (443)
- PostgreSQL (5432), MSSQL (1433), Redis (6379), MongoDB (27017)

### 2. Auto Attacker Profiling
- Tracks attacker IPs, targeted services, and interaction patterns
- Fingerprints TTPs (Tactics, Techniques, Procedures)
- Calculates risk scores (0-100) based on behavior

### 3. Threat Intelligence Export
- Auto-generates reports every 5 minutes
- Exports IOCs (Indicators of Compromise)
- SIEM-ready JSON format

### 4. Credential Harvesting
- Fake login page that looks completely real
- Captures usernames and passwords
- Logs all login attempts with IP addresses

## 🚀 Quick Start

### Step 1: Run the Web Dashboard
```bash
python web_dashboard.py
```

### Step 2: Run the Honeypot (Optional)
```bash
python main.py
```

### Step 3: Access the System

**For Attackers (Fake Login):**
- http://localhost:8080

**For You (Admin Dashboard):**
- http://localhost:8080/admin

## 📊 How It Works

1. **Attacker scans your system** → Honeypot detects scan
2. **3+ ports scanned in 10 seconds** → Triggers dynamic service generation
3. **Attacker connects to port 80/443** → Redirected to fake login page
4. **Attacker enters credentials** → Captured and logged
5. **All activity tracked** → Visible in admin dashboard

## 🎭 Deception Strategy

When attackers scan your system:
- Port 80/443 redirects them to a realistic login page
- They think they found a real admin portal
- They try to login → credentials captured
- System shows "Invalid credentials" error
- Attacker keeps trying → more data collected

## 📁 Output Files

- `logs/captured_credentials.json` - Stolen credentials
- `logs/attacker_profiles.json` - Real-time attacker profiles
- `logs/threat_report_*.json` - Periodic threat intelligence
- `logs/iocs_*.json` - Indicators of Compromise

## 🆚 vs Static Honeypots

| Feature | Honeyd/Cowrie | This System |
|---------|---------------|-------------|
| Service Generation | Static | **Dynamic** |
| Credential Capture | Limited | **Full Web UI** |
| Attacker Profiling | Basic | **Advanced TTPs** |
| Threat Intel | Manual | **Auto-export** |
| Adaptability | None | **Real-time** |

## 🧪 Testing

Simulate an attack:
```bash
python test_attack.py
```

Then check:
- Terminal output for detections
- http://localhost:8080/admin for captured data
- `logs/` folder for JSON reports

## 🔒 Security Note

This is a honeypot for research and security testing. Only deploy in controlled environments.

## 📝 License

Educational and research purposes only.
