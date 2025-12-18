#!/usr/bin/env python
"""
Notification System for Security Alerts
Sends alerts via email, console, and log files
"""

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import json
from datetime import datetime
import os

class SecurityNotifier:
    """
    Handles sending security notifications through various channels
    """
    
    def __init__(self, config=None):
        self.config = config or {
            'email': {
                'enabled': False,
                'smtp_server': 'smtp.gmail.com',
                'smtp_port': 587,
                'sender_email': '',
                'sender_password': '',
                'receiver_emails': []
            },
            'console': {'enabled': True},
            'log_file': {
                'enabled': True,
                'path': 'alerts/notifications.log'
            }
        }
        
        self.notification_count = 0
        
        print("Security Notifier initialized")
        print(f"   Channels: {'Email' if self.config['email']['enabled'] else ''} "
              f"{'Console' if self.config['console']['enabled'] else ''} "
              f"{'Log File' if self.config['log_file']['enabled'] else ''}")
    
    def send_alert(self, alert_data, channel='all'):
        """
        Send alert through specified channels
        """
        channels = []
        
        if channel == 'all':
            if self.config['email']['enabled']:
                channels.append('email')
            if self.config['console']['enabled']:
                channels.append('console')
            if self.config['log_file']['enabled']:
                channels.append('log_file')
        else:
            channels = [channel]
        
        for channel in channels:
            if channel == 'email':
                self.send_email_alert(alert_data)
            elif channel == 'console':
                self.send_console_alert(alert_data)
            elif channel == 'log_file':
                self.send_log_alert(alert_data)
        
        self.notification_count += 1
        return True
    
    def send_email_alert(self, alert_data):
        """Send alert via email"""
        try:
            email_config = self.config['email']
            
            if not email_config['enabled']:
                return False
            
            # Create message
            msg = MIMEMultipart()
            msg['From'] = email_config['sender_email']
            msg['To'] = ', '.join(email_config['receiver_emails'])
            msg['Subject'] = f"SECURITY ALERT: {alert_data.get('severity', 'UNKNOWN')} - {alert_data.get('pattern', 'Unknown Pattern')}"
            
            # Create email body
            body = self.format_alert_for_email(alert_data)
            msg.attach(MIMEText(body, 'plain'))
            
            # Connect to SMTP server
            with smtplib.SMTP(email_config['smtp_server'], email_config['smtp_port']) as server:
                server.starttls()
                server.login(email_config['sender_email'], email_config['sender_password'])
                server.send_message(msg)
            
            print(f"Email alert sent to {len(email_config['receiver_emails'])} recipients")
            return True
            
        except Exception as e:
            print(f"Failed to send email: {e}")
            return False
    
    def format_alert_for_email(self, alert_data):
        """Format alert data for email"""
        return f"""
SECURITY ALERT NOTIFICATION
===========================

Alert ID: {alert_data.get('id', 'N/A')}
Timestamp: {alert_data.get('timestamp', 'N/A')}
Severity: {alert_data.get('severity', 'N/A')}
Pattern: {alert_data.get('pattern', 'N/A')}

Details:
{alert_data.get('log_entry', 'N/A')}

Reason:
{alert_data.get('reason', 'N/A')}

IP Address: {alert_data.get('ip_address', 'N/A')}
Status: {alert_data.get('status', 'N/A')}

---
This is an automated security alert from your monitoring system.
Please investigate immediately if severity is CRITICAL or HIGH.
"""
    
    def send_console_alert(self, alert_data):
        """Display alert in console with colors"""
        severity = alert_data.get('severity', 'INFO')
        
        # Color codes
        colors = {
            'CRITICAL': '\033[91m',  # Red
            'HIGH': '\033[93m',      # Yellow
            'MEDIUM': '\033[96m',    # Cyan
            'LOW': '\033[92m',       # Green
            'INFO': '\033[94m'       # Blue
        }
        
        reset = '\033[0m'
        color = colors.get(severity, '\033[0m')
        
        print(f"{color}🚨 SECURITY ALERT {reset}")
        print(f"{color}  ID: {alert_data.get('id', 'N/A')}{reset}")
        print(f"{color}  Time: {alert_data.get('timestamp', 'N/A')}{reset}")
        print(f"{color}  Severity: {severity}{reset}")
        print(f"{color}  Pattern: {alert_data.get('pattern', 'N/A')}{reset}")
        print(f"{color}  Details: {alert_data.get('log_entry', 'N/A')[:100]}...{reset}")
        print(f"{color}  IP: {alert_data.get('ip_address', 'N/A')}{reset}")
        print()
        
        return True
    
    def send_log_alert(self, alert_data):
        """Log alert to file"""
        try:
            log_config = self.config['log_file']
            
            if not log_config['enabled']:
                return False
            
            log_file = log_config.get('path', 'alerts/notifications.log')
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            
            log_entry = {
                'timestamp': datetime.now().isoformat(),
                'notification_type': 'alert',
                'alert_data': alert_data
            }
            
            with open(log_file, 'a') as f:
                f.write(json.dumps(log_entry) + '\n')
            
            return True
            
        except Exception as e:
            print(f"Failed to log alert: {e}")
            return False
    
    def send_daily_report(self, statistics):
        """Send daily security report"""
        report = self.format_daily_report(statistics)
        
        # Send to all channels
        report_data = {
            'id': f"report_{datetime.now().strftime('%Y%m%d')}",
            'timestamp': datetime.now().isoformat(),
            'severity': 'INFO',
            'pattern': 'DAILY_REPORT',
            'log_entry': 'Daily Security Report',
            'reason': report
        }
        
        self.send_alert(report_data, channel='console')
        
        # Also save to file
        report_file = f"alerts/daily_report_{datetime.now().strftime('%Y%m%d')}.json"
        os.makedirs('alerts', exist_ok=True)
        
        with open(report_file, 'w') as f:
            json.dump({
                'date': datetime.now().strftime('%Y-%m-%d'),
                'statistics': statistics,
                'report': report
            }, f, indent=2)
        
        print(f"Daily report saved to: {report_file}")
    
    def format_daily_report(self, statistics):
        """Format daily statistics into report"""
        report = f"""
DAILY SECURITY REPORT
=====================
Date: {datetime.now().strftime('%Y-%m-%d')}
Generated: {datetime.now().strftime('%H:%M:%S')}

SUMMARY
-------
Total Alerts: {statistics.get('total', 0)}
Notifications Sent: {self.notification_count}

ALERT DISTRIBUTION
------------------"""
        
        if 'by_severity' in statistics:
            report += "\nBy Severity:"
            for severity, count in statistics['by_severity'].items():
                report += f"\n  {severity}: {count}"
        
        if 'by_pattern' in statistics:
            report += "\n\nBy Pattern:"
            for pattern, count in statistics['by_pattern'].items():
                report += f"\n  {pattern}: {count}"
        
        report += "\n\nRECOMMENDATIONS"
        report += "\n----------------"
        
        if statistics.get('total', 0) == 0:
            report += "\n• No security alerts detected. System appears secure."
        elif statistics.get('by_severity', {}).get('CRITICAL', 0) > 0:
            report += "\n• CRITICAL alerts detected. Immediate investigation required."
            report += "\n• Review firewall rules and authentication logs."
        else:
            report += "\n• Review warnings and medium-severity alerts."
            report += "\n• Consider implementing additional monitoring rules."
        
        return report

def test_notifier():
    """Test the notification system"""
    print("Testing Notification System")
    print("=" * 50)
    
    # Test configuration
    test_config = {
        'email': {
            'enabled': False,  # Set to True and add credentials to test email
            'smtp_server': 'smtp.gmail.com',
            'smtp_port': 587,
            'sender_email': 'your-email@gmail.com',
            'sender_password': 'your-password',
            'receiver_emails': ['admin@example.com']
        },
        'console': {'enabled': True},
        'log_file': {
            'enabled': True,
            'path': 'alerts/test_notifications.log'
        }
    }
    
    notifier = SecurityNotifier(test_config)
    
    # Test alert
    test_alert = {
        'id': 'alert_000001',
        'timestamp': datetime.now().isoformat(),
        'severity': 'CRITICAL',
        'pattern': 'brute_force',
        'log_entry': 'Multiple failed login attempts from 203.0.113.17',
        'reason': '5 failed login attempts in 2 minutes',
        'ip_address': '203.0.113.17',
        'status': 'NEW'
    }
    
    print("\nSending test alert...")
    notifier.send_alert(test_alert)
    
    # Test daily report
    print("\nSending daily report...")
    test_stats = {
        'total': 15,
        'by_severity': {'CRITICAL': 2, 'HIGH': 5, 'MEDIUM': 8},
        'by_pattern': {'brute_force': 10, 'port_scan': 3, 'malware': 2}
    }
    
    notifier.send_daily_report(test_stats)
    
    print("\nNotification system test completed")

if __name__ == "__main__":
    test_notifier()
