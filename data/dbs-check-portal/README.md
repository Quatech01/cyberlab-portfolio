# DBS Check Request and Tracking Portal

A full-stack Disclosure and Barring Service (DBS) check management system for UK employers — demonstrating JWT authentication, role-based access control, and secure handling of sensitive personal data.

## What This Demonstrates

The Disclosure and Barring Service (DBS) is a UK government agency that helps employers make safer recruitment decisions by processing criminal record checks. This project models the data handling, access control, and audit trail requirements of such a system.

**Core security concepts:**
- **JWT authentication** with separate access tokens (15-minute expiry) and refresh tokens (7-day expiry), stored server-side for revocation
- **CSRF protection** using per-session tokens stored in the database, validated on every state-changing request
- **Role-based access control (RBAC)** enforced in middleware: `employer` and `admin` roles with hard isolation between employers
- **Input validation** using server-side regex rules: UK NI number format (`AB123456C`), UK postcode format, and ISO 8601 dates
- **NI number masking** — sensitive National Insurance numbers are stored as-is but always returned with the first characters replaced (`*****456C`)
- **Parameterised queries** throughout — no SQL string concatenation
- **Audit log** recording every view, create, update, and delete with user ID and timestamp
- **bcrypt** password hashing at cost factor 12

## How It Works

```
backend/           Express API (Node.js)
  db/              SQLite schema + seed data
  middleware/      JWT auth + CSRF validation
  routes/          /api/auth, /api/applications, /api/admin
frontend/          Single-file SPA (no build step, all CSS/JS inline)
tests/             20 automated tests via node:test
```

**Data flow for a DBS check request:**

1. Employer logs in → receives `access_token` (JWT, 15 min), `refresh_token`, and `csrf_token`
2. Employer submits application with applicant's name, DOB, NI number, address, postcode, and check level (Basic / Standard / Enhanced / Enhanced with Barred List)
3. Backend validates NI format (`/^[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][0-9]{6}[A-D]$/i`), postcode format, and all required fields
4. Application is stored linked to the employer's `organisation_id`; NI is stored but masked on every API response
5. All access is logged to `audit_log` with `user_id`, `action`, `resource_id`, and timestamp
6. Admin can advance the application through stages: `submitted → identity_verified → dispatched → result_received`
7. GDPR erasure: admin can delete an application; the deletion is recorded in the audit log before the row is removed

## Quick Start

**Requirements:** Node.js 22+ and npm

```bash
# Install dependencies
cd backend && npm install

# Start the server
node index.js
# → Running on http://127.0.0.1:3000
```

Open `http://127.0.0.1:3000` in your browser.

**Demo accounts:**
| Account | Email | Password | Role |
|---------|-------|----------|------|
| System admin | admin@example.com | Admin@1234 | admin |
| Acme Healthcare | employer1@example.com | Test@1234 | employer |
| SafeGuard Schools | employer2@example.com | Test@1234 | employer |

**Run the tests:**
```bash
cd tests && npm test
```

## Example Output

**POST /api/auth/login:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiJ9...",
  "refresh_token": "eyJhbGciOiJIUzI1NiJ9...",
  "csrf_token": "a3f8b2c1d4e5..."
}
```

**POST /api/applications (response — NI masked):**
```json
{
  "id": 2,
  "organisation_id": 2,
  "applicant_name": "Alice Brown",
  "applicant_dob": "1992-07-14",
  "ni_number": "*****890C",
  "address_line1": "78 Oak Avenue",
  "postcode": "M1 1AE",
  "check_level": "enhanced",
  "role_applied_for": "Support Worker",
  "status": "submitted",
  "disclosure_code": null,
  "disclosure_date": null,
  "submitted_by": 2,
  "created_at": "2024-12-19 14:23:01"
}
```

**GET /api/admin/stats (admin only):**
```json
{
  "total_applications": 3,
  "by_status": [
    { "status": "submitted", "count": 2 },
    { "status": "result_received", "count": 1 }
  ],
  "by_check_level": [
    { "check_level": "enhanced", "count": 2 },
    { "check_level": "basic", "count": 1 }
  ],
  "approved_organisations": 4
}
```

## Key Takeaways

- **Employer isolation is a business rule, not just a UI concern.** The backend checks `organisation_id` on every application query — an employer with a valid JWT for organisation 2 will always receive 403 when requesting an application belonging to organisation 3, regardless of the application's ID.
- **CSRF tokens must be invalidated when a new session starts.** This project uses `INSERT OR REPLACE` keyed on `user_id`, ensuring each login generates a fresh token and the previous one stops working immediately.
- **NI numbers and sensitive identifiers should never appear in logs.** The `audit_log` table records resource IDs, not personal data. API responses mask the NI number so it cannot be exfiltrated via a log aggregation pipeline.
- **Parameterised queries are non-negotiable.** All DB operations use `db.prepare().run()` — user input is never concatenated into SQL strings. The input validation test confirms that `'; DROP TABLE users; --` in the NI field returns 400 without touching the database.
- **Short-lived access tokens limit breach impact.** A stolen access token is usable for at most 15 minutes; refresh token revocation (via the `revoked` flag) gives the server the ability to terminate any session immediately.

## Further Reading

- [Police Act 1997 — DBS legislation](https://www.legislation.gov.uk/ukpga/1997/50/part/V)
- [DBS Code of Practice](https://www.gov.uk/government/publications/dbs-code-of-practice)
- [OWASP Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
