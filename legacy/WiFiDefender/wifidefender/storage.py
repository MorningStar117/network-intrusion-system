import csv
import sqlite3
import threading
from .models import Alert


class AlertStore:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT,"
                " ts REAL, type TEXT, severity TEXT, source TEXT, target TEXT, message TEXT)")
            self.conn.commit()

    def add(self, a: Alert):
        with self.lock:
            self.conn.execute(
                "INSERT INTO alerts (ts,type,severity,source,target,message) VALUES (?,?,?,?,?,?)",
                (a.ts, a.type, a.severity, a.source, a.target, a.message))
            self.conn.commit()

    def query(self, text: str = "", severity: str = "", limit: int = 1000):
        sql, args = "SELECT ts,severity,type,source,target,message FROM alerts WHERE 1=1", []
        if text:
            sql += " AND (type LIKE ? OR source LIKE ? OR target LIKE ? OR message LIKE ?)"
            args += [f"%{text}%"] * 4
        if severity:
            sql += " AND severity=?"
            args.append(severity)
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def close(self):
        with self.lock:
            self.conn.close()

    def count(self) -> int:
        with self.lock:
            return self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def clear(self):
        with self.lock:
            self.conn.execute("DELETE FROM alerts")
            self.conn.commit()

    def export_csv(self, path: str):
        rows = self.query(limit=1_000_000)
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["timestamp", "severity", "type", "source", "target", "message"])
            w.writerows(rows)
