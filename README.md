# Network Forensic Audit Ledger & Packet Monitor

A lightweight, local network traffic monitor and packet analysis tool developed in Python. The system orchestrates low-level network discovery engines, parses live packet streams for cleartext security flags via a custom TShark wrapper, logs alert metrics, and serializes historical data fields into an interactive HTML dashboard.

## Features
* **Engine Integration:** Native packet stream orchestration utilizing a localized TShark console binary wrapper.
* **Dual-Tier Alert Analysis:** Hardcoded detection logic tracking plaintext data payloads (HTTP POST) and legacy insecure application protocols (TELNET).
* **Data Persistence Layer:** SQL relational auditing utilizing a localized SQLite database tracking architecture (`sqlite3`).
* **Executive Reporting Layer:** Zero-dependency static front-end generator that compiles raw database records into high-fidelity HTML interface dashboards.

## Project Architecture

* `sniffer.py` - Main engine wrapper, interface socket stream binding, and signature parsing logic.
* `dashboard.py` - Reads relational records and compiles the HTML executive reporting ledger interface.
* `reset_db.py` - Administrative utility to purge tracking tables and sanitize the SQL database backend.

## Dashboard Interface
<img width="1244" height="600" alt="image" src="https://github.com/user-attachments/assets/610e36af-e142-443c-8fbb-8605cbc4a6ad" />
