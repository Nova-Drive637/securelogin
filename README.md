# SecureLogin – Intelligent Two-Factor Authentication & Account Security System

**Live Demo:** [https://securelogin-3wq7.onrender.com/](https://securelogin-3wq7.onrender.com/)

## Features
- User registration & login with PBKDF2 password hashing
- Email-based 6-digit OTP 2FA (3-minute expiry, attempt limits, resend)
- Account lockout after 5 failed attempts
- Suspicious login detection (failed bursts + new IP)
- Active session management & remote logout
- Admin dashboard with users table, Chart.js analytics (Pie + Line), delete user, delete/clear login logs

## Tech Stack
- Backend: Python, Flask, Gunicorn
- Database: TiDB Cloud Serverless (MySQL Compatible)
- Email OTP: Brevo HTTPS API (with Gmail SMTP fallback locally)
- Frontend: HTML, Tailwind CSS, JavaScript, Chart.js
- Deployment: Render

## Local Setup
1. Clone repo: `git clone https://github.com/Nova-Drive637/securelogin.git`
2. Install: `pip install -r requirements.txt`
3. Create `.env` with DB/SMTP variables
4. Run: `python app.py` → `http://127.0.0.1:5000`