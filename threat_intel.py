import json
from datetime import datetime

class ThreatIntel:
    def __init__(self, output_dir="logs"):
        self.output_dir = output_dir
    
    def export_report(self, profiles):
        report = {
            "generated_at": datetime.now().isoformat(),
            "total_attackers": len(profiles),
            "attackers": []
        }
        
        for ip, data in profiles.items():
            attacker = {
                "ip": ip,
                "first_seen": data["first_seen"],
                "last_seen": data["last_seen"],
                "targeted_services": list(data["services"]),
                "ttps": list(data["ttps"]),
                "interaction_count": data["interaction_count"],
                "risk_score": data["risk_score"],
                "payloads_sample": data["payloads"][:5]
            }
            report["attackers"].append(attacker)
        
        report["attackers"].sort(key=lambda x: x["risk_score"], reverse=True)
        
        filename = f"{self.output_dir}/threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, "w") as f:
            json.dump(report, f, indent=2)
        
        print(f"[+] Threat intelligence report exported: {filename}")
        return filename
    
    def export_ioc(self, profiles):
        iocs = {
            "ips": [],
            "high_risk_ips": []
        }
        
        for ip, data in profiles.items():
            iocs["ips"].append(ip)
            if data["risk_score"] >= 70:
                iocs["high_risk_ips"].append({"ip": ip, "risk": data["risk_score"]})
        
        filename = f"{self.output_dir}/iocs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, "w") as f:
            json.dump(iocs, f, indent=2)
        
        return filename
