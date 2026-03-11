import json
from datetime import datetime
from collections import defaultdict
from ttp_analyzer import TTPAnalyzer

class AttackerProfiler:
    def __init__(self):
        self.profiles = defaultdict(lambda: {
            "first_seen": None,
            "last_seen": None,
            "services": set(),
            "ttps": set(),
            "payloads": [],
            "interaction_count": 0,
            "risk_score": 0
        })
        self.analyzer = TTPAnalyzer()
    
    def update_profile(self, ip, service, data=b"", port=None):
        now = datetime.now().isoformat()
        profile = self.profiles[ip]
        
        if not profile["first_seen"]:
            profile["first_seen"] = now
        profile["last_seen"] = now
        profile["services"].add(service)
        profile["interaction_count"] += 1
        
        if data:
            ttps = self.analyzer.analyze(data, service)
            profile["ttps"].update(ttps)
            if len(profile["payloads"]) < 10:
                profile["payloads"].append(data.decode('utf-8', errors='ignore')[:200])
        
        profile["risk_score"] = self.analyzer.calculate_risk(
            profile["ttps"], profile["interaction_count"]
        )
        
        self._save_profile(ip, profile)
        return profile
    
    def _save_profile(self, ip, profile):
        log_entry = {
            "ip": ip,
            "first_seen": profile["first_seen"],
            "last_seen": profile["last_seen"],
            "services": list(profile["services"]),
            "ttps": list(profile["ttps"]),
            "interaction_count": profile["interaction_count"],
            "risk_score": profile["risk_score"]
        }
        
        with open("logs/attacker_profiles.json", "a") as f:
            f.write(json.dumps(log_entry) + "\n")
    
    def get_profiles(self):
        return dict(self.profiles)