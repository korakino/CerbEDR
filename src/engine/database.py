import sqlite3
from datetime import *
from pathlib import Path
import os

def format_timestamp(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

class Database:
    def __init__(self, db_path=Path(__file__).resolve().parent.parent.parent / "db" / "Event.db"):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.cursor = self.conn.cursor()
        self.init_tables()

    def init_tables(self):
        
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS processes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pid INTEGER NOT NULL,
                ppid INTEGER,
                name TEXT,
                path TEXT,
                created_at INTEGER,
                terminated_at INTEGER,
                status TEXT,
                command_line TEXT
            )
        """)

        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pid INTEGER NOT NULL,
                name TEXT,
                path TEXT,
                severity TEXT,
                cause TEXT,
                score REAL,
                detected_at TEXT,
                command_line TEXT
            )
        """)
        self.conn.commit()

    def close(self):
        self.conn.close()
        
    def save_process(self, event):
        
        pid = event.get("pid")
        ppid = event.get("ppid")
        name = event.get("name")
        path = event.get("path")
        created_at = event.get("timestamp")
        status = "running"
        command_line = event.get("command_line")
        

        self.cursor.execute("""
                            INSERT INTO processes (pid, ppid, name, path, created_at, status, command_line) 
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """, (pid, ppid, name, path, created_at, status, command_line))
        self.conn.commit()
        
    def mark_terminated(self, pid, timestamp):
        
        self.cursor.execute("""
                            UPDATE processes 
                            SET terminated_at = ?, status = ? 
                            WHERE pid = ? AND status = 'running'
                            """, (timestamp, "terminated", pid))
        self.conn.commit()
        
        
    def save_alert(self, pid, name, path, severity, cause, detected_at, score, command_line):
        
        
        self.cursor.execute("""
                            INSERT INTO alerts (pid, name, path, severity, cause, score, detected_at, command_line) 
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            
                            """, (pid, name, path, severity, cause, score, detected_at, command_line))
        self.conn.commit()
        
    def extract_all_data(self, table):
        allowed_tables = {"processes", "alerts"}
        table_name = table.lower()
        if table_name not in allowed_tables:
            raise ValueError(f"Table non autorisée : {table}")

        self.cursor.execute(f"SELECT * FROM {table_name}")
        return self.cursor.fetchall()