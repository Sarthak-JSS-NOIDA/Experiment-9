# Experiment 9 — User authentication

Basic Express, MongoDB, and JWT authentication with account registration, bcrypt password hashing, a protected profile, and logout. The JWT is held in an HTTP-only cookie.

## Run locally

1. Install Node.js and MongoDB, then start MongoDB.
2. Run `npm install`.
3. Copy `.env.example` to `.env` and set a private `JWT_SECRET`.
4. Run `npm run dev` and open <http://localhost:3000>.

The app exits with a clear message if MongoDB is unavailable. For production, add HTTPS, rate limiting, CSRF protection, and stricter input validation.
