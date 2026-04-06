"""
Basic Antivirus Simulation - Flask Backend
Run: python app.py
Then open: http://localhost:5000
"""

from flask import Flask, render_template, request, jsonify, send_from_directory
import hashlib
import os
import shutil
import json
import datetime

app = Flask(__name__)

# ── QUARANTINE FOLDER ──────────────────────
QUARANTINE_DIR = os.path.join(os.path.dirname(__file__), "quarantine")
os.makedirs(QUARANTINE_DIR, exist_ok=True)

# ── SIGNATURE DATABASE (in-memory) ─────────
signature_db = {
    "d41d8cd98f00b204e9800998ecf8427e": "EICAR-Test-Empty-File",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR-Standard-Test",
    "abc123def456abc123def456abc12300": "FakeMalware.Trojan.GenA",
    "deadbeefdeadbeefdeadbeefdeadbeef": "FakeMalware.Worm.NetX",
    "cafebabecafebabecafebabecafebabe":  "FakeMalware.Ransomware.CryptoSim",
}

# ── SCAN LOG (in-memory) ───────────────────
scan_history = []


def compute_md5(filepath):
    """Compute real MD5 hash of a file on disk."""
    hasher = hashlib.md5()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception:
        return None


# ── ROUTES ─────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/signatures", methods=["GET"])
def get_signatures():
    return jsonify(signature_db)


@app.route("/api/signatures", methods=["POST"])
def add_signature():
    data = request.json
    h = data.get("hash", "").strip().lower()
    name = data.get("name", "").strip()
    if not h or not name:
        return jsonify({"error": "Hash and name required"}), 400
    if len(h) != 32:
        return jsonify({"error": "Invalid MD5 (must be 32 hex chars)"}), 400
    signature_db[h] = name
    return jsonify({"success": True, "hash": h, "name": name})


@app.route("/api/signatures/<hash_val>", methods=["DELETE"])
def delete_signature(hash_val):
    if hash_val in signature_db:
        del signature_db[hash_val]
        return jsonify({"success": True})
    return jsonify({"error": "Not found"}), 404


@app.route("/api/scan/folder", methods=["POST"])
def scan_folder():
    """Scan a real folder path on the local machine."""
    data = request.json
    folder = data.get("folder", "").strip()

    if not folder or not os.path.exists(folder):
        return jsonify({"error": f"Folder not found: {folder}"}), 400

    results = []
    all_files = []
    for root, _, files in os.walk(folder):
        for fname in files:
            all_files.append(os.path.join(root, fname))

    for filepath in all_files:
        md5 = compute_md5(filepath)
        threat = signature_db.get(md5) if md5 else None
        status = "THREAT" if threat else ("ERROR" if md5 is None else "CLEAN")
        results.append({
            "file": filepath,
            "name": os.path.basename(filepath),
            "hash": md5 or "N/A",
            "status": status,
            "threat": threat,
        })

    # Save to history
    scan_entry = {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "folder": folder,
        "total": len(results),
        "threats": sum(1 for r in results if r["status"] == "THREAT"),
        "results": results,
    }
    scan_history.append(scan_entry)

    return jsonify({"results": results, "total": len(results)})


@app.route("/api/scan/files", methods=["POST"])
def scan_uploaded_files():
    """Scan files uploaded via the browser."""
    uploaded = request.files.getlist("files")
    results = []

    for f in uploaded:
        data = f.read()
        md5 = hashlib.md5(data).hexdigest()
        threat = signature_db.get(md5)
        status = "THREAT" if threat else "CLEAN"
        results.append({
            "name": f.filename,
            "hash": md5,
            "status": status,
            "threat": threat,
            "file": f.filename,
        })

    return jsonify({"results": results, "total": len(results)})


@app.route("/api/quarantine", methods=["POST"])
def quarantine_file():
    """Move a file to quarantine folder."""
    data = request.json
    filepath = data.get("filepath", "")

    if not filepath or not os.path.exists(filepath):
        return jsonify({"error": "File not found"}), 400

    fname = os.path.basename(filepath)
    dest = os.path.join(QUARANTINE_DIR, fname)

    try:
        shutil.move(filepath, dest)
        return jsonify({"success": True, "moved_to": dest})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/quarantine/list", methods=["GET"])
def list_quarantine():
    files = os.listdir(QUARANTINE_DIR)
    return jsonify({"files": files, "count": len(files)})


@app.route("/api/history", methods=["GET"])
def get_history():
    return jsonify(scan_history)


@app.route("/api/report", methods=["GET"])
def export_report():
    return jsonify({
        "exported_at": datetime.datetime.now().isoformat(),
        "signatures_loaded": len(signature_db),
        "scan_history": scan_history,
    })


if __name__ == "__main__":
    print("\n" + "="*50)
    print("  Basic Antivirus Simulation")
    print("  Open your browser → http://localhost:5000")
    print("="*50 + "\n")
    app.run(debug=True, port=5000)
