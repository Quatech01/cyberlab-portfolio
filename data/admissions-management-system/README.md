# Admissions Management System

A full-stack UK school admissions platform demonstrating secure web application development with JWT authentication, role-based access control, and a full DevSecOps security layer.

## What This Demonstrates

This project shows how UK school admissions workflows can be built securely:

- **UK admissions criteria ranking** — looked-after children, sibling links, catchment area, and distance from school, as defined in the School Admissions Code 2021
- **JWT authentication** — short-lived access tokens (15 min) with long-lived refresh tokens (7 days), server-side token revocation, and CSRF protection
- **Role-based access control** — admins and officers manage all applications; applicants can only manage their own
- **DevSecOps in practice** — eight security controls applied together: Helmet headers, CSRF tokens, input validation, rate limiting, parameterised queries, bcrypt hashing, JWT auth, and RBAC

## How It Works

```
backend/         Express API — auth, applications, admin routes
  db/            SQLite via node:sqlite (Node.js built-in)
  middleware/    JWT auth + CSRF enforcement, RBAC role checks
  routes/        auth.js, applications.js, admin.js
frontend/        Self-contained SPA — login, dashboard, application form
tests/           26 node:test cases covering all 6 test groups
```

The server starts with a seeded SQLite database (admin, officer, two applicant users, two sample applications). All routes enforce either `requireAuth` or `requireAuth + requireRole`. Every mutating request must include a valid `X-CSRF-Token` header, generated on login and stored server-side.

Application ranking follows the School Admissions Code priority order. Each application receives a numeric score: looked-after children score −1000, sibling link −100, catchment −10, then plus distance in km. The admin dashboard displays applications sorted ascending by this score.

## Quick Start

```bash
# Install and start the backend
cd backend && npm install && node index.js

# Open the frontend
# Navigate to http://localhost:3000

# Default credentials (seed data)
# Admin:   admin@test.local   / Admin1234!
# Officer: officer@test.local / Officer1234!
# Parent:  parent1@test.local / Parent1234!
```

## Running the Tests

```bash
cd tests && npm test
```

```
Group 1 — Health           1 test   server startup, /health endpoint
Group 2 — Auth flow        6 tests  register, login, bad password, token refresh, /me
Group 3 — RBAC             4 tests  admin/officer access, applicant blocked
Group 4 — Security headers 4 tests  X-Content-Type-Options, X-Frame-Options, CSP, HSTS
Group 5 — Input validation 3 tests  empty fields, bad email, SQL injection
Group 6 — Business logic   8 tests  CRUD, ranking, offers, waiting list, stats

26 tests  26 pass  0 fail
```

## Example API Responses

**Login:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiJ9...",
  "refresh_token": "eyJhbGciOiJIUzI1NiJ9...",
  "csrf_token": "a3f9c...",
  "user": { "id": 1, "username": "admin", "role": "admin" }
}
```

**Create application:**
```json
{
  "id": 3,
  "child_name": "Emma Clarke",
  "child_dob": "2017-03-20",
  "home_postcode": "SW1A 1AA",
  "catchment_flag": 1,
  "sibling_link": 0,
  "looked_after": 0,
  "status": "submitted",
  "ranking_score": -8.0,
  "gdpr_consent": 1
}
```

**Admin application list (ranked):**
```json
[
  { "child_name": "Bob Williams", "ranking_score": -97.5, "status": "under_review" },
  { "child_name": "Alice Johnson", "ranking_score": -8.8, "status": "submitted" }
]
```

## Security Controls

| Control | Implementation |
|---|---|
| Security headers | Helmet.js — CSP, HSTS, X-Frame-Options, X-Content-Type-Options |
| CSRF protection | Random token generated on login, required on POST/PUT/DELETE via `X-CSRF-Token` header |
| Input validation | express-validator — email format, postcode regex, length limits |
| Rate limiting | 20 req/15 min on auth routes, 100 req/min on API routes |
| Parameterised queries | node:sqlite prepared statements throughout — no string concatenation |
| Password hashing | bcrypt, cost factor 12 |
| JWT authentication | HS256, 15-minute access tokens, 7-day refresh tokens with server-side revocation |
| Role-based access | admin, officer, applicant — enforced in middleware before route handlers |

## Key Takeaways

1. CSRF tokens are necessary even when using JWT — they prevent cross-origin requests from using a valid token stored in memory via XHR
2. Refresh token rotation (revoke on use, issue new) limits the window of exposure if a refresh token is stolen
3. Parameterised queries make SQL injection impossible regardless of what the user inputs — the injection string is stored safely as text
4. UK admissions ranking must be computed server-side; never trust a client-submitted priority score

## Further Reading

- [School Admissions Code 2021 — DfE](https://www.gov.uk/government/publications/school-admissions-code--2)
- [OWASP Top 10 — Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)
