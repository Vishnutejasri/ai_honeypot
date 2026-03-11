import socket
import threading
from collections import defaultdict
from datetime import datetime, timedelta

class ScanDetector:
    def __init__(self, threshold=5, window=10):
        self.port_scans = defaultdict(lambda: {"ports": set(), "last_seen": None})
        self.threshold = threshold
        self.window = window
        self.lock = threading.Lock()
    
    def record_scan(self, ip, port):
        with self.lock:
            now = datetime.now()
            if self.port_scans[ip]["last_seen"]:
                if now - self.port_scans[ip]["last_seen"] > timedelta(seconds=self.window):
                    self.port_scans[ip]["ports"].clear()
            
            self.port_scans[ip]["ports"].add(port)
            self.port_scans[ip]["last_seen"] = now
            
            return len(self.port_scans[ip]["ports"]) >= self.threshold
    
    def get_scanned_ports(self, ip):
        with self.lock:
            return list(self.port_scans[ip]["ports"])
