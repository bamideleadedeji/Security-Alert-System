#!/usr/bin/env python
"""
Advanced Alert Detection Engine
Analyzes patterns and detects security threats
"""

import re
from datetime import datetime, timedelta
from collections import defaultdict
import json

class AlertEngine:
    """
    Advanced security alert detection with pattern analysis
    """
    
    def __init__(self):
        self.patterns = self.load_detection_patterns()
        self.alert_history = []
        self.ip_tracker = defaultdict(list)
        
        print("Alert Engine initialized")
        print(f"Loaded {len(self.patterns)} detection patterns")
    
    def load_detection_patterns(self):
        """Load security detection patterns"""
        patterns = {
            'brute_force': {
                'keywords': ['failed login', 'authentication failed', 'invalid password'],
                'threshold': 5,  # events within time window
                'time_window': 300,  # 5 minutes in seconds
                'severity': 'CRITICAL'
            },
            'port_scan': {
                'keywords': ['port scan', 'connection attempt', 'multiple ports'],
                'threshold': 10,
                'time_window': 60,
                'severity': 'HIGH'
            },
            'sql_injection': {
                'patterns': [r'SELECT.*FROM', r'UNION.*SELECT', r'DROP TABLE', r'OR.*1=1'],
                'severity': 'CRITICAL'
            },
            'ddos_attempt': {
                'keywords': ['flood', 'too many connections', 'rate limit exceeded'],
                'threshold': 100,
                'time_window': 10,
                'severity': 'HIGH'
            },
            'malware': {
                'keywords': ['malware', 'virus', 'trojan', 'ransomware', 'exploit'],
                'severity': 'CRITICAL'
            }
        }
        return patterns
    
    def analyze_log_entry(self, log_entry, timestamp=None):
        """
        Analyze a log entry against all detection patterns
        """
        if timestamp is None:
            timestamp = datetime.now()
        
        alerts = []
        
        # Extract IP address if present
        ip_address = self.extract_ip_address(log_entry)
        
        # Check each pattern
        for pattern_name, pattern_config in self.patterns.items():
            detection = self.check_pattern(log_entry, pattern_name, pattern_config, timestamp, ip_address)
            if detection:
                alerts.append(detection)
        
        return alerts
    
    def extract_ip_address(self, text):
        """Extract IP address from text"""
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        match = re.search(ip_pattern, text)
        return match.group(0) if match else None
    
    def check_pattern(self, log_entry, pattern_name, pattern_config, timestamp, ip_address):
        """
        Check log entry against a specific pattern
        """
        log_entry_upper = log_entry.upper()
        
        # Check for keyword matches
        if 'keywords' in pattern_config:
            for keyword in pattern_config['keywords']:
                if keyword.upper() in log_entry_upper:
                    return self.create_alert(
                        pattern_name=pattern_name,
                        log_entry=log_entry,
                        timestamp=timestamp,
                        severity=pattern_config['severity'],
                        reason=f"Keyword match: {keyword}",
                        ip_address=ip_address
                    )
        
        # Check for regex patterns
        if 'patterns' in pattern_config:
            for regex_pattern in pattern_config['patterns']:
                if re.search(regex_pattern, log_entry, re.IGNORECASE):
                    return self.create_alert(
                        pattern_name=pattern_name,
                        log_entry=log_entry,
                        timestamp=timestamp,
                        severity=pattern_config['severity'],
                        reason=f"Pattern match: {regex_pattern}",
                        ip_address=ip_address
                    )
        
        # Check for threshold-based patterns (brute force, DDoS)
        if ip_address and 'threshold' in pattern_config and 'time_window' in pattern_config:
            self.ip_tracker[ip_address].append(timestamp)
            
            # Clean old entries
            time_window_ago = timestamp - timedelta(seconds=pattern_config['time_window'])
            self.ip_tracker[ip_address] = [
                t for t in self.ip_tracker[ip_address] 
                if t > time_window_ago
            ]
            
            # Check threshold
            if len(self.ip_tracker[ip_address]) >= pattern_config['threshold']:
                return self.create_alert(
                    pattern_name=pattern_name,
                    log_entry=log_entry,
                    timestamp=timestamp,
                    severity=pattern_config['severity'],
                    reason=f"Threshold exceeded: {len(self.ip_tracker[ip_address])} events from {ip_address}",
                    ip_address=ip_address
                )
        
        return None
    
    def create_alert(self, pattern_name, log_entry, timestamp, severity, reason, ip_address=None):
        """Create an alert object"""
        alert = {
            'id': f"alert_{len(self.alert_history) + 1:06d}",
            'timestamp': timestamp.isoformat(),
            'pattern': pattern_name,
            'severity': severity,
            'log_entry': log_entry[:200],  # Truncate if too long
            'reason': reason,
            'ip_address': ip_address,
            'status': 'NEW'
        }
        
        self.alert_history.append(alert)
        return alert
    
    def get_recent_alerts(self, count=10, severity=None):
        """Get recent alerts, optionally filtered by severity"""
        alerts = self.alert_history[-count:] if count else self.alert_history
        
        if severity:
            alerts = [a for a in alerts if a['severity'] == severity]
        
        return alerts[::-1]  # Return in reverse order (newest first)
    
    def get_alert_statistics(self):
        """Get alert statistics"""
        if not self.alert_history:
            return {'total': 0}
        
        stats = {
            'total': len(self.alert_history),
            'by_severity': defaultdict(int),
            'by_pattern': defaultdict(int),
            'by_hour': defaultdict(int)
        }
        
        for alert in self.alert_history:
            stats['by_severity'][alert['severity']] += 1
            stats['by_pattern'][alert['pattern']] += 1
            
            # Group by hour
            hour = datetime.fromisoformat(alert['timestamp']).strftime('%H:00')
            stats['by_hour'][hour] += 1
        
        return stats
    
    def save_alerts(self, filename="alerts/alert_database.json"):
        """Save alerts to JSON file"""
        import os
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        with open(filename, 'w') as f:
            json.dump({
                'generated_at': datetime.now().isoformat(),
                'total_alerts': len(self.alert_history),
                'alerts': self.alert_history
            }, f, indent=2)
        
        print(f"Alerts saved to {filename}")
    
    def load_alerts(self, filename="alerts/alert_database.json"):
        """Load alerts from JSON file"""
        try:
            with open(filename, 'r') as f:
                data = json.load(f)
                self.alert_history = data.get('alerts', [])
            print(f"Loaded {len(self.alert_history)} alerts from {filename}")
        except FileNotFoundError:
            print(f"Alert database not found: {filename}")

def test_alert_engine():
    """Test the alert engine with sample logs"""
    print("Testing Alert Engine")
    print("=" * 50)
    
    engine = AlertEngine()
    
    # Test logs
    test_logs = [
        "2024-05-01 09:16:01 DENY: Failed login from 203.0.113.17",
        "2024-05-01 09:16:02 DENY: Failed login from 203.0.113.17",
        "2024-05-01 09:16:03 DENY: Failed login from 203.0.113.17",
        "2024-05-01 09:16:04 DENY: Failed login from 203.0.113.17",
        "2024-05-01 09:16:05 DENY: Failed login from 203.0.113.17",
        "2024-05-01 10:30:15 INFO: User admin SELECT * FROM users",
        "2024-05-01 11:45:22 WARNING: Port scan detected from 10.0.0.5",
        "2024-05-01 14:20:45 CRITICAL: Malware detected in upload",
        "2024-05-01 16:05:25 ERROR: DROP TABLE users attempted"
    ]
    
    print("\nAnalyzing test logs...")
    for i, log in enumerate(test_logs, 1):
        print(f"  {i}. {log}")
        alerts = engine.analyze_log_entry(log)
        
        if alerts:
            for alert in alerts:
                print(f"ALERT: {alert['pattern']} ({alert['severity']})")
    
    # Show statistics
    print("\nAlert Statistics:")
    stats = engine.get_alert_statistics()
    print(f"   Total alerts: {stats['total']}")
    
    if stats['total'] > 0:
        for severity, count in stats['by_severity'].items():
            print(f"   {severity}: {count}")
    
    # Save alerts
    engine.save_alerts()
    
    print("\nAlert engine test completed")

if __name__ == "__main__":
    test_alert_engine()
