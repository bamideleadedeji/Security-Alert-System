from flask import Flask, jsonify
import json
import os
from datetime import datetime

app = Flask(__name__)

@app.route('/')
def home():
    html_content = """
    <html>
    <body style="font-family: Arial; padding: 20px;">
        <h1>Security Dashboard</h1>
        <p>Total Alerts: <span id="count">0</span></p>
        <button onclick="loadAlerts()">Refresh</button>
        <div id="alerts" style="margin-top: 20px;">Loading alerts...</div>
        
        <script>
            function loadAlerts() {
                fetch('/api/alerts')
                    .then(r => r.json())
                    .then(data => {
                        // Update count
                        document.getElementById('count').textContent = data.count;
                        
                        // Update alerts list
                        const alertsDiv = document.getElementById('alerts');
                        if (data.alerts.length > 0) {
                            let html = '';
                            data.alerts.forEach(a => {
                                let color = '#ffcccc';
                                if (a.severity === 'HIGH') color = '#ff9966';
                                if (a.severity === 'MEDIUM') color = '#ffff99';
                                if (a.severity === 'LOW') color = '#ccffcc';
                                
                                html += '<div style="border-left: 4px solid ' + color + '; padding: 10px; margin: 10px 0; background: white;">';
                                html += '<strong>' + a.time + '</strong> - ';
                                html += '<span style="font-weight: bold; color: ' + (a.severity === 'CRITICAL' ? 'red' : 'orange') + '">';
                                html += a.severity + '</span><br>';
                                html += a.message + '<br>';
                                html += '<small>IP: ' + (a.ip || 'N/A') + '</small>';
                                html += '</div>';
                            });
                            alertsDiv.innerHTML = html;
                        } else {
                            alertsDiv.innerHTML = '<p>No alerts detected</p>';
                        }
                    });
            }
            
            // Load alerts on page load
            loadAlerts();
            
            // Auto-refresh every 10 seconds
            setInterval(loadAlerts, 10000);
        </script>
    </body>
    </html>
    """
    return html_content

@app.route('/api/alerts')
def get_alerts():
    """Return alert data - first check file, then use sample"""
    alerts_list = []
    
    # Try to load from alert database
    alert_file = 'alerts/alert_database.json'
    if os.path.exists(alert_file):
        try:
            with open(alert_file, 'r') as f:
                data = json.load(f)
                file_alerts = data.get('alerts', [])
                
                for alert in file_alerts[-5:]:  # Last 5 alerts
                    alerts_list.append({
                        'time': datetime.fromisoformat(alert['timestamp']).strftime('%H:%M:%S'),
                        'severity': alert.get('severity', 'UNKNOWN'),
                        'message': alert.get('log_entry', 'No message'),
                        'ip': alert.get('ip_address', 'N/A')
                    })
        except Exception as e:
            print(f"Note: Could not load alerts file: {e}")
    
    # If no alerts from file, use sample data
    if not alerts_list:
        alerts_list = [
            {
                'time': datetime.now().strftime('%H:%M:%S'),
                'severity': 'CRITICAL',
                'message': 'SSH brute force attack detected',
                'ip': '203.0.113.17'
            },
            {
                'time': datetime.now().strftime('%H:%M:%S'),
                'severity': 'HIGH',
                'message': 'Port scanning activity',
                'ip': '10.0.0.5'
            },
            {
                'time': datetime.now().strftime('%H:%M:%S'),
                'severity': 'MEDIUM',
                'message': 'Multiple failed login attempts',
                'ip': '192.168.1.100'
            }
        ]
    
    return jsonify({
        'count': len(alerts_list),
        'alerts': alerts_list,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/health')
def health_check():
    return jsonify({
        'status': 'healthy',
        'service': 'security_dashboard',
        'timestamp': datetime.now().isoformat()
    })

def create_sample_alerts():
    """Create sample alert file if it doesn't exist"""
    os.makedirs('alerts', exist_ok=True)
    
    if not os.path.exists('alerts/alert_database.json'):
        sample_data = {
            'alerts': [
                {
                    'id': 'alert_001',
                    'timestamp': datetime.now().isoformat(),
                    'severity': 'CRITICAL',
                    'pattern': 'brute_force',
                    'log_entry': '5 failed SSH login attempts from 203.0.113.17',
                    'ip_address': '203.0.113.17',
                    'status': 'NEW'
                },
                {
                    'id': 'alert_002',
                    'timestamp': datetime.now().isoformat(),
                    'severity': 'HIGH',
                    'pattern': 'port_scan',
                    'log_entry': 'Port scanning detected from 10.0.0.5',
                    'ip_address': '10.0.0.5',
                    'status': 'NEW'
                }
            ]
        }
        
        with open('alerts/alert_database.json', 'w') as f:
            json.dump(sample_data, f, indent=2)
        
        print("Created sample alert database")

if __name__ == '__main__':
    print("=" * 60)
    print("SECURITY ALERT DASHBOARD")
    print("=" * 60)
    
    create_sample_alerts()
    
    print("Sample data ready")
    print("Starting dashboard...")
    print("Open: http://localhost:8080")
    print("API: http://localhost:8080/api/alerts")
    print("Health: http://localhost:8080/health")
    print("-" * 60)
    print("Press Ctrl+C to stop")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=8080, debug=False)
