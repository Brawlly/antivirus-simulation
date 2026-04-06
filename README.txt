# Basic Antivirus Simulation
A Python Flask-based antivirus simulation tool.
Educational use only.

## Setup & Run

1. Install Flask:
   pip install flask

2. Run the app:
   python app.py

3. Open browser:
   http://localhost:5000

## Features
- Upload files or scan a local folder path
- MD5 hash comparison against signature database
- Add/remove signatures live
- Quarantine threats (moves files to /quarantine folder)
- Scan history log
- Export JSON report

## Project Structure
antivirus_project/
├── app.py              ← Flask backend
├── requirements.txt    ← Dependencies
├── templates/
│   └── index.html      ← Frontend UI
└── quarantine/         ← Auto-created when threats quarantined
