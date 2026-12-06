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
