#!/usr/bin/env python
"""
Real-time Security Log Monitor
Watches log files for security events and triggers alerts
"""

import time
import os
import yaml
from datetime import datetime
import hashlib
from pathlib import Path
import threading

class SecurityMonitor:
    """
    Monitors log files for security events in real-time
    """
    
    def __init__(self, config_file="config.yaml"):
        self.config = self.load_config(config_file)
        self.log_file = self.config['monitor']['log_file']
        self.check_interval = self.config['monitor']['check_interval']
        self.alert_threshold = self.config['monitor']['alert_threshold']
        
        # Alert rules
        self.rules = self.config['rules']
        
        # Tracking
        self.last_position = 0
        self.alert_count = 0
        self.events_detected = []
        self.running = False
        
        print(f"Security Monitor initialized")
        print(f"Monitoring: {self.log_file}")
        print(f"Check interval: {self.check_interval}s")
        print(f"Alert threshold: {self.alert_threshold} events")
    
    def load_config(self, config_file):
        """Load configuration from YAML file"""
        try:
            with open(config_file, 'r') as f:
                return yaml.safe_load(f)
        except FileNotFoundError:
            print(f"Config file {config_file} not found. Using defaults.")
            return {
                'monitor': {'log_file': 'logs.txt', 'check_interval': 2, 'alert_threshold': 3},
                'rules': {'critical': ['DENY', 'ERROR'], 'warning': ['WARNING']}
            }
    
    def start_monitoring(self):
        """Start the monitoring process"""
        print(f"Starting security monitoring at {datetime.now().strftime('%H:%M:%S')}")
        print("-" * 50)
        
        self.running = True
        self.last_position = self.get_file_size()
        
        try:
            while self.running:
                self.check_logs()
                time.sleep(self.check_interval)
        except KeyboardInterrupt:
            print("\nMonitoring stopped by user")
        finally:
            self.generate_report()
    
    def get_file_size(self):
        """Get current file size"""
        try:
            return os.path.getsize(self.log_file)
        except FileNotFoundError:
            print(f"Log file {self.log_file} not found!")
            return 0
    
    def check_logs(self):
        """Check for new log entries"""
        current_size = self.get_file_size()
        
        if current_size > self.last_position:
            # New content added
            with open(self.log_file, 'r') as f:
                f.seek(self.last_position)
                new_content = f.read(current_size - self.last_position)
                
                if new_content.strip():
                    self.process_new_logs(new_content)
            
            self.last_position = current_size
    
    def process_new_logs(self, new_content):
        """Process newly added log entries"""
        lines = new_content.strip().split('\n')
        
        for line in lines:
            if line.strip():  # Skip empty lines
                self.analyze_log_entry(line.strip())
    
    def analyze_log_entry(self, log_entry):
        """Analyze a single log entry for security events"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # Check for critical events
        for severity, keywords in self.rules.items():
            for keyword in keywords:
                if keyword in log_entry.upper():
                    event = {
                        'timestamp': timestamp,
                        'log_entry': log_entry,
                        'severity': severity.upper(),
                        'keyword': keyword,
                        'source': self.log_file
                    }
                    
                    self.events_detected.append(event)
                    self.alert_count += 1
                    
                    # Display alert
                    self.display_alert(event)
                    
                    # Check threshold
                    if self.alert_count >= self.alert_threshold:
                        self.trigger_threshold_alert()
                    
                    return  # Stop checking after first match
    
    def display_alert(self, event):
        """Display security alert"""
        colors = {
            'CRITICAL': '🔴',
            'WARNING': '🟡', 
            'INFO': '🟢'
        }
        
        icon = colors.get(event['severity'], '⚪')
        
        print(f"{icon} [{event['timestamp']}] {event['severity']}: {event['log_entry'][:80]}...")
        
        # Log to file
        self.log_alert(event)
    
    def log_alert(self, event):
        """Log alert to file"""
        alert_log = f"alerts/alert_history.log"
        os.makedirs('alerts', exist_ok=True)
        
        with open(alert_log, 'a') as f:
            f.write(f"{event['timestamp']} | {event['severity']} | {event['log_entry']}\n")
    
    def trigger_threshold_alert(self):
        """Trigger alert when threshold is reached"""
        print(f"\nALERT THRESHOLD REACHED! {self.alert_count} security events detected")
        print("   Consider investigating the source immediately.")
        
        # Reset counter
        self.alert_count = 0
    
    def generate_report(self):
        """Generate monitoring report"""
        if not self.events_detected:
            print("\nNo security events detected during monitoring period.")
            return
        
        print(f"\nSECURITY MONITORING REPORT")
        print("=" * 50)
        
        # Count by severity
        severity_counts = {}
        for event in self.events_detected:
            severity = event['severity']
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        print(f"Total events detected: {len(self.events_detected)}")
        for severity, count in severity_counts.items():
            print(f"  {severity}: {count} events")
        
        # Save report
        report_file = f"alerts/report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(report_file, 'w') as f:
            f.write(f"Security Monitoring Report\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total events: {len(self.events_detected)}\n\n")
            
            for severity, count in severity_counts.items():
                f.write(f"{severity}: {count}\n")
            
            f.write("\nRecent Events:\n")
            for event in self.events_detected[-10:]:  # Last 10 events
                f.write(f"{event['timestamp']} | {event['severity']} | {event['log_entry']}\n")
        
        print(f"\n📄 Report saved to: {report_file}")
    
    def stop_monitoring(self):
        """Stop the monitoring process"""
        self.running = False
        print("\n🛑 Stopping security monitor...")

def simulate_log_entries(log_file, interval=3, duration=30):
    """
    Simulate log entries being added (for testing)
    """
    print(f"\nSimulating log entries for {duration} seconds...")
    
    test_entries = [
        "[SIMULATION] INFO: Routine system check",
        "[SIMULATION] WARNING: High memory usage detected",
        "[SIMULATION] DENY: Unauthorized access attempt",
        "[SIMULATION] INFO: User session started",
        "[SIMULATION] CRITICAL: Security violation detected",
        "[SIMULATION] INFO: Backup completed",
        "[SIMULATION] DENY: Port scanning detected",
        "[SIMULATION] WARNING: Failed authentication",
        "[SIMULATION] INFO: System updated",
        "[SIMULATION] DENY: Malware signature found"
    ]
    
    import random
    import time
    
    start_time = time.time()
    entry_count = 0
    
    while time.time() - start_time < duration:
        # Select random entry
        entry = random.choice(test_entries)
        timestamp = datetime.now().strftime('[%Y-%m-%d %H:%M:%S]')
        full_entry = f"{timestamp} {entry}\n"
        
        # Append to log file
        with open(log_file, 'a') as f:
            f.write(full_entry)
        
        entry_count += 1
        print(f"  Added: {entry}")
        time.sleep(interval)
    
    print(f"Added {entry_count} simulated log entries")

def main():
    """Main function"""
    print("=" * 60)
    print("REAL-TIME SECURITY MONITOR")
    print("=" * 60)
    
    # Initialize monitor
    monitor = SecurityMonitor()
    
    # Start monitoring in a separate thread
    monitor_thread = threading.Thread(target=monitor.start_monitoring)
    monitor_thread.daemon = True
    monitor_thread.start()
    
    # Simulate log entries (for testing)
    simulate_log_entries(monitor.log_file, interval=2, duration=20)
    
    # Let monitoring continue a bit longer
    time.sleep(5)
    
    # Stop monitoring
    monitor.stop_monitoring()
    monitor_thread.join(timeout=2)
    
    print("\n" + "=" * 60)
    print("Monitoring session completed")

if __name__ == "__main__":
    main()
