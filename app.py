from flask import Flask, render_template, jsonify
from scanner import WiFiScanner
import logging
import atexit

# Disable Flask request logs to keep only security scanner output in console.
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

# Initialize app and start scanner once when the server boots.
app = Flask(__name__)
scanner = WiFiScanner()
scanner.start()
atexit.register(scanner.stop)

# Serve the dashboard UI.
@app.route('/')
def index():
    return render_template('index.html')

# Basic network + log payload.
@app.route('/api/data')
def get_data():
    return jsonify(scanner.get_data())


# Unified payload used by the real-time dashboard.
@app.route('/api/dashboard')
def get_dashboard():
    return jsonify(scanner.get_dashboard_payload())

# Connected interface intelligence payload.
@app.route('/api/connected')
def get_connected():
    return jsonify(scanner.get_connected_info())

# Run a local production-like Flask server.
if __name__ == '__main__':
    print("Starting WIFI Attack Prevention...")
    app.run(host='127.0.0.1', port=5000, debug=False)
