import sqlite3
import threading
import json
import csv
from typing import List, Dict, Any

class Storage:
    def __init__(self, db_path: str = "packet_reaper.db"):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL,
                    level TEXT,
                    type TEXT,
                    src TEXT,
                    dst TEXT,
                    detail TEXT
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS hosts (
                    ip TEXT PRIMARY KEY,
                    mac TEXT,
                    vendor TEXT,
                    first_seen REAL,
                    last_seen REAL,
                    packet_count INTEGER
                )
            ''')
            conn.commit()
            conn.close()

    def log_alert(self, ts: float, level: str, alert_type: str, src: str, dst: str, detail: str):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO alerts (ts, level, type, src, dst, detail)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (ts, level, alert_type, src, dst, detail))
            conn.commit()
            conn.close()

    def update_host(self, ip: str, mac: str, vendor: str, ts: float):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            # Handle empty strings properly for vendors
            vendor_val = vendor if vendor else ""
            cursor.execute('''
                INSERT INTO hosts (ip, mac, vendor, first_seen, last_seen, packet_count)
                VALUES (?, ?, ?, ?, ?, 1)
                ON CONFLICT(ip) DO UPDATE SET
                    mac=excluded.mac,
                    vendor=CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE hosts.vendor END,
                    last_seen=excluded.last_seen,
                    packet_count=hosts.packet_count + 1
            ''', (ip, mac, vendor_val, ts, ts))
            conn.commit()
            conn.close()

    def get_recent_alerts(self, n: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM alerts ORDER BY ts DESC LIMIT ?', (n,))
            rows = cursor.fetchall()
            conn.close()
            return [dict(row) for row in rows]

    def get_top_talkers(self, n: int = 10) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT ip, packet_count FROM hosts ORDER BY packet_count DESC LIMIT ?', (n,))
            rows = cursor.fetchall()
            conn.close()
            return [dict(row) for row in rows]

    def get_hosts(self) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM hosts ORDER BY last_seen DESC')
            rows = cursor.fetchall()
            conn.close()
            return [dict(row) for row in rows]

    def export_json(self, path: str):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM alerts ORDER BY ts ASC')
            alerts = [dict(row) for row in cursor.fetchall()]
            cursor.execute('SELECT * FROM hosts ORDER BY packet_count DESC')
            hosts = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
        with open(path, 'w') as f:
            json.dump({"alerts": alerts, "hosts": hosts}, f, indent=2)

    def export_csv(self, path: str):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM alerts ORDER BY ts ASC')
            alerts = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
        if not alerts:
            return
            
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=alerts[0].keys())
            writer.writeheader()
            writer.writerows(alerts)
