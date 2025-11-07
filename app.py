from flask import Flask, jsonify, request, send_from_directory
import psutil
import os

app = Flask(__name__)  # ✅ Fixed: _name_ → __name__

# Suspicious keywords for detecting keyloggers
SUSPICIOUS_KEYWORDS = [
    "keylogger", "hook", "logger", "stealth",
    "sniffer", "stealer", "capture", "keyboard", "spy"
]

def is_suspicious(name, cmdline):
    """Check if a process name or command line looks suspicious."""
    if not name:
        return False
    lower_name = name.lower()
    if any(k in lower_name for k in SUSPICIOUS_KEYWORDS):
        return True
    if cmdline:
        cmd = " ".join(cmdline).lower()
        if any(k in cmd for k in SUSPICIOUS_KEYWORDS):
            return True
    return False


@app.route("/scan")
def scan_processes():
    suspicious = []
    logs = []
    scanned = 0

    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            pid = proc.info['pid']
            name = proc.info['name'] or "Unknown"
            cmdline = proc.info['cmdline'] or []
            scanned += 1
            logs.append(f"Scanning: {name} (PID: {pid})...")

            if is_suspicious(name, cmdline):
                suspicious.append({
                    "pid": pid,
                    "name": name,
                    "cmdline": " ".join(cmdline) if cmdline else "No command line info"
                })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return jsonify({
        "status": "completed",
        "hostname": os.getenv("COMPUTERNAME", "Unknown"),
        "platform": os.name,
        "totalScanned": scanned,       # ✅ Fixed: matches frontend key
        "suspicious": suspicious,
        "logs": logs
    })


@app.route("/kill", methods=["POST"])
def kill_process():
    try:
        data = request.get_json()
        pid = int(data["pid"])
        proc = psutil.Process(pid)
        proc.terminate()
        return jsonify({"status": "success", "message": f"✅ Killed process PID {pid}"})
    except psutil.NoSuchProcess:
        return jsonify({"status": "error", "message": "Process already stopped"}), 404
    except psutil.AccessDenied:
        return jsonify({"status": "error", "message": "Permission denied! Run as Administrator."}), 403
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/")
def index():
    """Serve the dashboard HTML."""
    return send_from_directory(".", "index.html")


if __name__ == "__main__":  # ✅ Fixed: _name_ → __name__
    print("🚀 Keylogger Detection Backend Running on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True)
