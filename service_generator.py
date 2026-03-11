import socket
import threading

class ServiceGenerator:
    TEMPLATES = {
        3306: {"name": "MySQL", "banner": b"5.7.33-log MySQL Community Server\n"},
        22: {"name": "SSH", "banner": b"SSH-2.0-OpenSSH_8.2p1\n"},
        21: {"name": "FTP", "banner": b"220 (vsFTPd 3.0.3)\n"},
        80: {"name": "HTTP", "banner": b"HTTP/1.1 302 Found\r\nLocation: http://localhost:8080\r\nContent-Length: 0\r\n\r\n"},
        443: {"name": "HTTPS", "banner": b"HTTP/1.1 302 Found\r\nLocation: http://localhost:8080\r\nContent-Length: 0\r\n\r\n"},
        5432: {"name": "PostgreSQL", "banner": b"PostgreSQL 12.5\n"},
        1433: {"name": "MSSQL", "banner": b"Microsoft SQL Server 2019\n"},
        6379: {"name": "Redis", "banner": b"+PONG\r\n"},
        27017: {"name": "MongoDB", "banner": b"MongoDB 4.4.0\n"},
        8080: {"name": "HTTP-Proxy", "banner": b"HTTP/1.1 302 Found\r\nLocation: http://localhost:8080\r\nContent-Length: 0\r\n\r\n"}
    }
    
    def __init__(self, handler_callback):
        self.active_services = {}
        self.handler_callback = handler_callback
        self.lock = threading.Lock()
    
    def spawn_service(self, port):
        with self.lock:
            if port in self.active_services:
                return False
            
            template = self.TEMPLATES.get(port, {
                "name": f"Unknown-{port}",
                "banner": b"Service Ready\n"
            })
            
            try:
                server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server.bind(("0.0.0.0", port))
                server.listen(5)
                
                self.active_services[port] = {
                    "socket": server,
                    "template": template,
                    "thread": threading.Thread(target=self._run_service, args=(port, server, template))
                }
                self.active_services[port]["thread"].daemon = True
                self.active_services[port]["thread"].start()
                
                print(f"[+] Dynamically spawned {template['name']} on port {port}")
                return True
            except Exception as e:
                print(f"[-] Failed to spawn service on port {port}: {e}")
                return False
    
    def _run_service(self, port, server, template):
        while True:
            try:
                client, addr = server.accept()
                threading.Thread(target=self.handler_callback, 
                               args=(client, addr, template["name"], template["banner"], port)).start()
            except:
                break
