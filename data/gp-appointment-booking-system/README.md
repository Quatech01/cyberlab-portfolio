# GP Appointment Booking System

An NHS-style GP appointment booking platform demonstrating secure full-stack web development with JWT authentication, role-based access control, and UK-specific compliance considerations.

## What This Demonstrates

- **JWT Authentication** — access tokens (15m) and refresh tokens (7d) with server-side revocation
- **Role-Based Access Control** — patient, gp, and admin roles enforced at every endpoint
- **CSRF Protection** — tokens generated on login, validated on all state-changing requests
- **Security Headers** — Helmet middleware: CSP, X-Frame-Options, HSTS, X-Content-Type-Options
- **Input Validation** — express-validator on all API boundaries; parameterised SQLite queries throughout
- **Rate Limiting** — 20 req/15min on auth routes, 100 req/min on API
- **bcrypt Password Hashing** — cost factor 12
- **Audit Logging** — all logins, bookings, and cancellations logged with timestamp and IP

## How It Works

```
backend/           Express API (JWT auth, SQLite via node:sqlite)
├── db/            Schema, seed data, DatabaseSync instance
├── middleware/    JWT auth, CSRF protection, RBAC
└── routes/        auth, appointments, gps, admin
frontend/          Self-contained SPA (login/register, role dashboards, booking UI)
tests/             22 tests: health, auth, RBAC, security headers, input validation, business logic
```

**Demo roles:**
| Username   | Password     | Role    |
|------------|-------------|---------|
| admin      | Admin123!   | admin   |
| dr.smith   | Doctor123!  | gp      |
| dr.jones   | Doctor123!  | gp      |
| patient1   | Patient123! | patient |
| patient2   | Patient123! | patient |

## Quick Start

```bash
cd backend && npm install
node index.js
# Visit http://localhost:3000
```

**Run tests:**
```bash
cd backend && npm install
cd ../tests && npm test
```

## Example Output

Booking an appointment:
```json
POST /api/appointments
{ "slot_id": 1, "reason": "Blood pressure check" }

201 Created
{
  "id": 2,
  "status": "confirmed",
  "slot_date": "2027-02-01",
  "start_time": "09:00",
  "end_time": "09:30",
  "gp_name": "Dr Sarah Smith",
  "surgery_name": "Riverside Surgery"
}
```

## Key Takeaways

1. JWT access tokens should have short expiry (15m); refresh tokens enable seamless re-auth without re-login
2. CSRF tokens protect state-changing API calls even when JWT is transmitted via Authorization header
3. `node:sqlite` (Node 22+) provides synchronous SQLite access without native addon compilation
4. Role checks in middleware (not per-route inline code) prevent accidental privilege escalation
5. Parameterised queries prevent SQL injection regardless of what the client submits

## Further Reading

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP JWT Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [NHS Digital Standards for Web Applications](https://digital.nhs.uk/developer/guides-and-documentation/security-and-authorisation)
