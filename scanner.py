import socket
import threading
import time
from datetime import datetime
import json

class NetworkPortScanner:
    def __init__(self, timeout=1, max_threads=100):
        self.timeout = timeout
        self.max_threads = max_threads
        self.open_ports = []
        self.scan_results = {}
        
    def scan_port(self, target, port):
        """Scan individual port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((target, port))
            sock.close()
            
            if result == 0:
                service = self.get_service_name(port)
                self.open_ports.append({
                    "port": port,
                    "service": service,
                    "status": "open"
                })
                print(f"Port {port} ({service}) - OPEN")
        except Exception as e:
            pass
    
    def get_service_name(self, port):
        """Get common service name for port"""
        common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 443: "HTTPS",
            1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL"
        }
        return common_ports.get(port, "Unknown")
    
    def scan_target(self, target, port_range=(1, 1000)):
        """Scan target host for open ports"""
        print(f"Scanning {target}...")
        start_time = time.time()
        
        threads = []
        for port in range(port_range[0], port_range[1] + 1):
            thread = threading.Thread(target=self.scan_port, args=(target, port))
            threads.append(thread)
            thread.start()
            
            # Limit concurrent threads
            if len(threads) >= self.max_threads:
                for t in threads:
                    t.join()
                threads = []
        
        # Wait for remaining threads
        for t in threads:
            t.join()
        
        scan_time = time.time() - start_time
        
        # Prepare results
        self.scan_results = {
            "target": target,
            "scan_date": datetime.now().isoformat(),
            "scan_duration": f"{scan_time:.2f} seconds",
            "ports_scanned": port_range[1] - port_range[0] + 1,
            "open_ports": self.open_ports,
            "security_notes": self.generate_security_notes()
        }
        
        return self.scan_results
    
    def generate_security_notes(self):
        """Generate basic security recommendations"""
        notes = []
        open_ports = [port["port"] for port in self.open_ports]
        
        # Common vulnerable ports
        vulnerable_ports = {
            21: "FTP - Use SFTP/FTPS instead",
            23: "Telnet - Use SSH instead", 
            135: "RPC - Restrict access",
            139: "NetBIOS - Often targeted",
            445: "SMB - Keep patched",
            3389: "RDP - Use VPN + 2FA"
        }
        
        for port, note in vulnerable_ports.items():
            if port in open_ports:
                notes.append(f"Port {port}: {note}")
        
        if not notes:
            notes.append("No obviously vulnerable ports detected")
            
        return notes
    
    def save_scan_report(self, filename="scan_report.json"):
        """Save scan results to JSON file"""
        with open(filename, 'w') as f:
            json.dump(self.scan_results, f, indent=4)
        print(f"Scan report saved to {filename}")
    
    def load_scan_report(self, filename="scan_report.json"):
        """Load previous scan results"""
        with open(filename, 'r') as f:
            return json.load(f)

if __name__ == "__main__":
    scanner = NetworkPortScanner()
    
    # Scan localhost for demo (replace with target IP)
    target = "127.0.0.1"  # Change this to your target
    results = scanner.scan_target(target, (20, 100))
    
    scanner.save_scan_report()
    
    print(f"\nScan completed! Found {len(scanner.open_ports)} open ports.")
    print("\nSecurity Notes:")
    for note in results["security_notes"]:
        print(f"- {note}")