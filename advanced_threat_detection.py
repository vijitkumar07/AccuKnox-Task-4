
import json
import re
import sqlite3
import argparse
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from pathlib import Path

SAMPLE_LOGS = [
    {"timestamp": "2026-12-18T10:00:00", "ip": "192.168.1.10", "username": "admin", "event": "failed_login"},
    {"timestamp": "2026-12-18T10:01:00", "ip": "192.168.1.10", "username": "admin", "event": "failed_login"},
    {"timestamp": "2026-12-18T10:02:00", "ip": "192.168.1.10", "username": "admin", "event": "failed_login"},
    {"timestamp": "2026-12-18T10:03:00", "ip": "192.168.1.10", "username": "admin", "event": "failed_login"},
    {"timestamp": "2026-12-18T10:04:00", "ip": "192.168.1.10", "username": "admin", "event": "failed_login"},
    {"timestamp": "2026-12-18T10:05:00", "ip": "192.168.1.20", "username": "rahul", "event": "successful_login"},
    {"timestamp": "2026-12-18T10:06:00", "ip": "192.168.1.30", "username": "priya", "event": "failed_login"},
    {"timestamp": "2026-12-18T10:07:00", "ip": "invalid-ip", "username": "test", "event": "failed_login"}
]

class ThreatAnalyzer:
    def __init__(self, threshold=5, window=300):
        self.threshold = threshold
        self.window = window
        self.logs = []
        self.threats = []

    def valid_ip(self, ip):
        pattern = r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$"
        return bool(re.match(pattern, str(ip)))

    def parse_time(self, value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            return None

    def load_data(self, filename=None):
        if filename and Path(filename).exists():
            with open(filename, "r", encoding="utf-8") as file:
                self.logs = json.load(file)
        else:
            self.logs = SAMPLE_LOGS

        if not isinstance(self.logs, list):
            raise ValueError("Input must contain a JSON list")

    def add_threat(self, category, ip, username, severity, details):
        threat = {
            "category": category,
            "ip": ip,
            "username": username,
            "severity": severity,
            "details": details
        }
        if threat not in self.threats:
            self.threats.append(threat)

    def detect_brute_force(self):
        attempts = defaultdict(list)

        for log in self.logs:
            if log.get("event", "").lower() != "failed_login":
                continue

            ip = log.get("ip")
            timestamp = self.parse_time(log.get("timestamp"))

            if self.valid_ip(ip) and timestamp:
                attempts[ip].append(timestamp)

        for ip, timestamps in attempts.items():
            timestamps.sort()

            for index, start in enumerate(timestamps):
                end = start + timedelta(seconds=self.window)
                count = sum(t <= end for t in timestamps[index:])

                if count >= self.threshold:
                    self.add_threat(
                        "BRUTE_FORCE", ip, None, "CRITICAL",
                        f"{count} failed attempts within {self.window} seconds"
                    )
                    break

    def detect_account_attacks(self):
        failures = Counter()

        for log in self.logs:
            if log.get("event", "").lower() == "failed_login":
                failures[log.get("username", "unknown")] += 1

        for username, count in failures.items():
            if count >= self.threshold:
                self.add_threat(
                    "ACCOUNT_ATTACK", None, username, "HIGH",
                    f"{count} failed login attempts"
                )

    def detect_invalid_ips(self):
        for log in self.logs:
            ip = log.get("ip", "")

            if not self.valid_ip(ip):
                self.add_threat(
                    "INVALID_IP", str(ip), log.get("username"),
                    "HIGH", "Invalid IP address detected"
                )

    def analyze(self):
        self.threats = []
        self.detect_brute_force()
        self.detect_account_attacks()
        self.detect_invalid_ips()

        return {
            "analysis_time": datetime.now().isoformat(),
            "total_events": len(self.logs),
            "failed_logins": sum(
                log.get("event", "").lower() == "failed_login"
                for log in self.logs
            ),
            "threat_count": len(self.threats),
            "severity_summary": dict(
                Counter(t["severity"] for t in self.threats)
            ),
            "threats": self.threats
        }

    def save_report(self, result, filename):
        with open(filename, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=4)

    def save_database(self, result, filename):
        with sqlite3.connect(filename) as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    ip TEXT,
                    username TEXT,
                    severity TEXT NOT NULL,
                    details TEXT,
                    detected_at TEXT NOT NULL
                )
            """)

            connection.executemany("""
                INSERT INTO threats
                (category, ip, username, severity, details, detected_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, [
                (
                    t["category"], t["ip"], t["username"],
                    t["severity"], t["details"], result["analysis_time"]
                )
                for t in result["threats"]
            ])

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=None)
    parser.add_argument("--report", default="threat_report.json")
    parser.add_argument("--database", default="threats.db")
    parser.add_argument("--threshold", type=int, default=5)

    args = parser.parse_args()

    if args.threshold < 2:
        parser.error("Threshold must be at least 2")

    analyzer = ThreatAnalyzer(threshold=args.threshold)
    analyzer.load_data(args.input)

    result = analyzer.analyze()
    analyzer.save_report(result, args.report)
    analyzer.save_database(result, args.database)

    print(json.dumps(result, indent=4))
    print("\nAnalysis completed successfully.")

if __name__ == "__main__":
    main()