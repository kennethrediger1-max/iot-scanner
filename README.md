# IoT Network Scanner

A local, open-source web application designed to help nonprofits and small organizations discover smart (IoT) devices on their network, identify open services and known CVEs, and receive plain-English remediation guidance.

Built with **FastAPI**, **Nmap**, and a single-page **Tailwind CSS** UI. Finding rules are derived from the CRC IoT Scan Kit (`app/core/rules.py`).

## Features
- **Guided Setup:** Detects local Nmap installation and provides OS-specific install commands.
- **Authorization Gate:** Enforces explicit user authorization and restricts scans to RFC 1918 private subnets.
- **Automated Discovery & Vulnerability Mapping:** Performs host discovery, service/OS detection, and maps findings to CVEs and end-of-life status.
- **Actionable Reporting:** Assigns an overall A–F security grade with prioritized fixes and links to NIST NVD records.

## Prerequisites
- **Python:** 3.10 or higher
- **Nmap:** Latest version ([nmap.org/download](https://nmap.org/download.html))
  - *Windows:* Ensure **Npcap** is checked during installation, or install via `winget install Insecure.Nmap`.
- **Privileges:** Administrator (Windows) or `sudo` (macOS/Linux) privileges are required for OS detection and raw packet scans.

## Project Structure
```text
iot-scanner/
├── app/
│   ├── main.py          # FastAPI entry point
│   └── core/
│       └── rules.py     # CRC IoT Scan Kit finding rules
├── tests/               # Unit and integration tests (pytest)
├── requirements.txt     # Production dependencies
├── requirements-dev.txt # Development & test dependencies
├── .env.example         # Environment variable template
├── build.sh             # macOS/Linux PyInstaller build script
└── build.bat            # Windows PyInstaller build script

```

## Installation & Setup

### 1. Clone the Repository
```bash
git clone [https://github.com/kennethrediger1-max/iot-scanner.git](https://github.com/kennethrediger1-max/iot-scanner.git)
cd iot-scanner
```

### 2. Create a Virtual Environment & Install Dependencies
**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### 3. Environment Configuration
Copy the example environment file and adjust values if needed:
```bash
cp .env.example .env
```
*(No private API keys are required for local operation. Do not commit `.env` to version control.)*

## Running the Application

**Windows (Run PowerShell as Administrator):**
```powershell
python -m uvicorn app.main:app --port 8000
```

**macOS / Linux:**
```bash
sudo "$(which python)" -m uvicorn app.main:app --port 8000
```

Once running, open your browser to: **http://127.0.0.1:8000**

## Running Tests
```bash
pytest -q tests
```

## Building a Standalone Executable
PyInstaller builds for the OS it runs on, so run the appropriate script on your target platform:
- **Windows:** `build.bat` -> outputs `dist\iot-scanner.exe` (prompts for Administrator)
- **macOS / Linux:** `./build.sh` -> outputs `dist/iot-scanner` (run with `sudo`)

> **Note:** Nmap must still be installed on the target machine running the executable.

## Legal & Ethical Disclaimer
Only scan networks that you own or have explicit written permission to test. Unauthorized network scanning may violate local, state, or federal laws.
