# AuditChain — DBMS course project
Students: Abdullah Al Faiyaz Sina (232-15-547), Md. Olidur Rahman (232-15-564).

## Run
Install Python 3.9+ if necessary. Extract ZIP. Double-click START.bat on Windows, or open terminal in the folder and run `python app.py`. Open http://127.0.0.1:8000 in a browser. No pip/npm dependencies. Keep terminal open. SQLite database is created automatically.

## Demo sequence
1. Add a student. Observe INSERT event. Edit and delete a record to demonstrate UPDATE and DELETE.
2. Click Verify hash chain: all events valid.
3. Click Simulate tampering and confirm: first event changes, verification flags its ID. Normal writes are blocked.
4. Reset demo database to clear demo data and restore a valid chain.

## Database design
records(id PK, name, email UNIQUE, department)
audit_logs(id PK, actor, action, details, created_at, prev_hash, hash)
chain_state(id PK CHECK id=1, log_count, head_hash)
action_summary: SQL view using GROUP BY and COUNT.
Audit logs intentionally retain historical details even after records are deleted. Each record mutation and its log insertion are in one atomic transaction; BEGIN IMMEDIATE serializes writers. Parameterized SQL helps prevent injection.

## REST API
GET /api/dashboard — records, logs, verification, summary
GET /api/verify — integrity result
POST /api/records — JSON name, email, department
PUT /api/records/{id} — same JSON fields
DELETE /api/records/{id}
POST /api/demo/tamper — intentionally modifies oldest log
POST /api/demo/reset — destructive demo reset

## Hash algorithm
SHA-256 over canonical JSON array [id, actor, action, details, created_at, prev_hash]. The first event uses 64 zeros as previous hash. Verification recomputes each hash, checks order and previous links, then compares count and head against chain_state. A local checkpoint detects simple truncation but cannot protect against an attacker rewriting both chain and checkpoint. Production needs external trusted checkpoints, authentication, authorization, protected logging and disabled demo routes. This is a local educational demonstration, not a production security service.
