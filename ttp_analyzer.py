import re
from datetime import datetime

class TTPAnalyzer:
    PATTERNS = {
        "sql_injection": [rb"union\s+select", rb"or\s+1\s*=\s*1", rb"'\s*or\s*'", rb"sleep\(", rb"benchmark\("],
        "command_injection": [rb";\s*cat\s+", rb"\|\s*ls", rb"`.*`", rb"\$\(.*\)", rb"&&\s*id"],
        "brute_force": [rb"admin", rb"root", rb"password", rb"123456", rb"test"],
        "directory_traversal": [rb"\.\./", rb"\.\.\\", rb"%2e%2e"],
        "xss": [rb"<script", rb"javascript:", rb"onerror=", rb"onload="],
        "recon": [rb"nmap", rb"masscan", rb"nikto", rb"sqlmap", rb"metasploit"]
    }
    
    def analyze(self, data, service):
        ttps = []
        data_lower = data.lower()
        
        for ttp, patterns in self.PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, data_lower):
                    ttps.append(ttp)
                    break
        
        if len(data) > 1000:
            ttps.append("buffer_overflow_attempt")
        
        if service == "SSH" and data.count(b"\n") > 3:
            ttps.append("ssh_brute_force")
        
        return list(set(ttps))
    
    def calculate_risk(self, ttps, interaction_count):
        base_score = 30
        ttp_score = len(ttps) * 15
        interaction_score = min(interaction_count * 5, 40)
        return min(base_score + ttp_score + interaction_score, 100)
