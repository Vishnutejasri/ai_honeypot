import socket
import threading
import os
import time
from profiler import AttackerProfiler
from scanner_detector import ScanDetector
from service_generator import ServiceGenerator
from threat_intel import ThreatIntel

class AdaptiveHoneypot:
    def __init__(self):
        self.profiler = AttackerProfiler()
        self.scanner = ScanDetector(threshold=3, window=10)
        self.generator = ServiceGenerator(self.handle_client)
        self.threat_intel = ThreatIntel()
        self.interaction_log = []
        
        os.makedirs("logs", exist_ok=True)
    
    def handle_client(self, client, addr, service_name, banner, port):
        ip = addr[0]
        print(f"[+] {service_name} connection from {ip}:{addr[1]}")
        
        try:
            client.send(banner)
            data = client.recv(4096)
            
            log_entry = {
                "timestamp": time.time(),
                "ip": ip,
                "port": port,
                "service": service_name,
                "data": data.decode('utf-8', errors='ignore')[:500]
            }
            self.interaction_log.append(log_entry)
            
            profile = self.profiler.update_profile(ip, service_name, data, port)
            print(f"[!] {ip} - Risk: {profile['risk_score']} - TTPs: {list(profile['ttps'])}")
            
            if data:
                client.send(b"Access Denied\n")
        except:
            pass
        finally:
            client.close()
    
    def monitor_port(self, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.listen(1)
        sock.settimeout(1)
        
        while True:
            try:
                client, addr = sock.accept()
                ip = addr[0]
                
                if self.scanner.record_scan(ip, port):
                    scanned_ports = self.scanner.get_scanned_ports(ip)
                    print(f"[!] Port scan detected from {ip}: {scanned_ports}")
                    
                    for scanned_port in scanned_ports:
                        if scanned_port != port:
                            self.generator.spawn_service(scanned_port)
                
                client.close()
            except socket.timeout:
                continue
            except:
                break
    
    def start(self, monitor_ports=[3306, 22, 21, 80, 443, 5432, 1433]):
        print("[*] Starting Adaptive Honeypot System")
        
        for port in monitor_ports:
            threading.Thread(target=self.monitor_port, args=(port,), daemon=True).start()
            print(f"[*] Monitoring port {port}")
        
        threading.Thread(target=self.periodic_report, daemon=True).start()
        
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] Shutting down...")
            self.generate_final_report()
    
    def periodic_report(self):
        while True:
            time.sleep(300)
            profiles = self.profiler.get_profiles()
            if profiles:
                self.threat_intel.export_report(profiles)
                self.threat_intel.export_ioc(profiles)
    
    def generate_final_report(self):
        profiles = self.profiler.get_profiles()
        if profiles:
            report_file = self.threat_intel.export_report(profiles)
            ioc_file = self.threat_intel.export_ioc(profiles)
            print(f"[+] Final reports generated: {report_file}, {ioc_file}")

if __name__ == "__main__":
    honeypot = AdaptiveHoneypot()
    honeypot.start()