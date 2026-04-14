from flask import Flask, render_template, jsonify
from scanner import WiFiScanner
import logging
import atexit

# Disable default flask logging to keep console clean
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__)
scanner = WiFiScanner()
scanner.start()
atexit.register(scanner.stop)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/data')
def get_data():
    return jsonify(scanner.get_data())


@app.route('/api/dashboard')
def get_dashboard():
    return jsonify(scanner.get_dashboard_payload())

@app.route('/api/connected')
def get_connected():
    return jsonify(scanner.get_connected_info())

if __name__ == '__main__':
    print("Starting WIFI Attack Prevention...")
    app.run(host='127.0.0.1', port=5000, debug=False)
