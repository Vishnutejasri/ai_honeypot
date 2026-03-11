import socket
import time

def test_honeypot():
    ports = [3306, 22, 21, 80, 443]
    
    print("[*] Simulating attacker port scan...\n")
    
    # Scan multiple ports quickly to trigger detection
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex(('127.0.0.1', port))
            
            if result == 0:
                print(f"[+] Port {port} is open - connecting...")
                try:
                    sock.send(b"SELECT * FROM users WHERE username='admin' OR 1=1--\n")
                    response = sock.recv(1024)
                    print(f"    Response: {response[:50]}")
                except:
                    pass
            else:
                print(f"[-] Port {port} closed")
            
            sock.close()
        except Exception as e:
            print(f"[-] Error on port {port}: {e}")
        
        time.sleep(0.5)  # Quick scan
    
    print("\n[*] Attack simulation complete!")
    print("[*] Check Terminal 1 for honeypot detections")
    print("[*] Check http://localhost:8080 for dashboard")

if __name__ == "__main__":
    test_honeypot()
