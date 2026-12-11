# GRC Ops

A centralised platform for security controls, risks, compliance requirements and audits.

## Features
- Sign-in with roles: admin, manager (edit) and viewer (read only)
- Compliance register with search, filters and inline editing
- Control mapping to ISO 27001, NIST CSF and CIS Controls
- Implementation status tracking and a prioritised gap list
- Risk register with a 5x5 heatmap
- Audit findings tracker
- Evidence uploads linked to controls
- Responsibilities assigned per department
- Readiness reports with CSV export (controls, risks, findings)

## Run
Requires Node.js 18 or newer.

    npm install
    npm start

Open http://localhost:3000 and sign in as `admin@grc.local` with password `admin123`.
Change that password straight away with the Password button, or set your own before first run:

    ADMIN_PASSWORD='something-long' npm start

Options: `PORT` (default 3000) and `DATA_DIR` (default `./data`).

## Data
Everything lives in `DATA_DIR`: the SQLite database `grc.db` and uploaded files in `uploads/`.
Sample data is created on first run. Delete the folder to start over, and back it up to keep your records.

## Before exposing it beyond your own machine
Put it behind HTTPS (for example a reverse proxy such as Caddy or nginx), change the admin password, and review who has the manager and admin roles.

## Structure
    server.js          Express API, SQLite, sessions, uploads
    public/index.html  Single-page interface
