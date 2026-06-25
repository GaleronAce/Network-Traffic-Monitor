import pyshark
import sqlite3
from datetime import datetime

def init_db():
    conn = sqlite3.connect('network_logs.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            dest_ip TEXT,
            protocol TEXT,
            length INTEGER,
            alert_type TEXT,
            details TEXT
        )
    ''')
    conn.commit()
    conn.close()

def log_alert(src, dst, proto, length, alert_type, details):
    conn = sqlite3.connect('network_logs.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (timestamp, source_ip, dest_ip, protocol, length, alert_type, details)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), src, dst, proto, length, alert_type, details))
    conn.commit()
    conn.close()
    print(f"[!] {alert_type} LOGGED: {details}")

def start_sniffer():
    init_db()
    print(" [*] Wireshark Core Interface Linked. Monitoring live traffic...")
    
    # Monitoring loopback interface
    capture = pyshark.LiveCapture(
        interface=r'\Device\NPF_Loopback', 
        bpf_filter='tcp port 8080 or tcp port 21 or tcp port 23'
    )
    try:
        for packet in capture.sniff_continuously():
            # INNER TRY: Protects against missing packet attributes
            try:
                if 'IP' in packet:
                    src_ip = packet.ip.src
                    dst_ip = packet.ip.dst
                    proto = packet.highest_layer
                    length = packet.length

                    if 'TCP' in packet:
                        if str(packet.tcp.srcport) == '20498' or str(packet.tcp.dstport) == '20498':
                            continue

                    #RULE 1: Detect Unencrypted Web Traffic (HTTP POST)
                    if 'HTTP' in packet:
                        host = getattr(packet.http, 'host', 'Unknown')

                        if hasattr(packet.http, 'request_method') and packet.http.request_method == 'POST' and host != 'Unknown':
                            details = f"Unencrypted POST data sent to host: {host}"
                            log_alert(src_ip, dst_ip, proto, length, "CRITICAL: Plaintext Data", details)

                    #RULE 2: Flag legacy plaintext protocols
                    elif proto in ['FTP', 'TELNET']:
                        details = f"Insecure legacy protocol detected: {proto}"
                        log_alert(src_ip, dst_ip, proto, length, "HIGH: Insecure Protocol", details)
                        
            except AttributeError:
                pass

    except KeyboardInterrupt:
        print("\n\n [-] Sniffer stopped gracefully. Finalizing database...", flush=True)
        print(" [*] Closing Wireshark background streams cleanly.", flush=True)
        import os
        os._exit(0)
    
    finally:
        try:
            capture.close()
        except Exception:
            pass

        import sys
        sys.exit(0)
if __name__ == "__main__":
    start_sniffer()