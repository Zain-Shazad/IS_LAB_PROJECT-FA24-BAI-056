
# SecureVault Micro-Finance

An Information Security semester project developed using Python and Flask.

## Project Overview

SecureVault is a micro-finance prototype designed to demonstrate essential security mechanisms for protecting customer information and managing loan applications.

## Technologies Used

- Python
- Flask
- SQLite
- HTML and CSS
- Scrypt password hashing
- TOTP Multi-Factor Authentication
- AES-256-GCM encryption
- HMAC-SHA256 integrity verification
- Role-Based Access Control (RBAC)
- Kali Linux
- Nmap
- tcpdump
- iptables

## Main Features

- User authentication and MFA
- Encrypted customer information
- Integrity-protected audit logs
- Role-based permissions
- Loan application and approval workflow
- Network scanning and firewall filtering demonstration
- Phishing-awareness exercise

## Project Structure

- `app.py` – Main Flask application
- `database.py` – Database operations
- `auth.py` – Authentication and MFA
- `encryption.py` – Data encryption
- `integrity.py` – Audit integrity verification
- `access_control.py` – Role-based access control
- `network_security.py` – Network security functions
- `templates/` – HTML templates
- `static/` – CSS and static files

## How to Run

1. Install Python.
2. Install the required packages:

   `pip install -r requirements.txt`

3. Run the application:

   `python app.py`

4. Open the local address displayed in the terminal.

## Project Note

This is an academic prototype developed for an Information Security semester project. It is not intended for production financial use.
