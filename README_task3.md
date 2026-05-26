# 🔐 Secure Coding Review — Python Login System

A complete **Secure Code Review** of a Python Login & Authentication System, identifying vulnerabilities and providing remediation steps. Built as **Task 3** of the CodeAlpha Cybersecurity Internship.

## 📁 Files

| File | Description |
|------|-------------|
| `vulnerable_login.py` | Intentionally insecure Python login system (for educational review) |
| `secure_login.py` | Fully remediated secure version |
| `code_review_report.html` | Interactive security audit report |

## 🔍 Vulnerabilities Found

| # | Vulnerability | Severity |
|---|--------------|----------|
| 1 | SQL Injection in login() and register() | 🔴 Critical |
| 2 | Weak MD5 Password Hashing (No Salt) | 🔴 Critical |
| 3 | Hardcoded Credentials & Secret Keys | 🔴 Critical |
| 4 | No Input Validation | 🔴 Critical |
| 5 | No Account Lockout (Brute Force) | 🔴 Critical |
| 6 | No Authorization Checks | 🟠 High |
| 7 | Sensitive Data Exposed in Output | 🟠 High |
| 8 | No Audit Logging | 🟠 High |
| 9 | Password Visible While Typing | 🟡 Medium |
| 10 | Default Weak Admin Account | 🟠 High |
| 11 | No Password Strength Check | 🟡 Medium |
| 12 | Unauthenticated Password Reset | 🟠 High |
| 13 | No Username Uniqueness Check | 🟡 Medium |
| 14 | Unauthorized User Deletion | 🟠 High |

## 🛠️ Tools & Methods Used

- **Method:** Manual Code Inspection + Static Analysis
- **Standard:** OWASP Top 10 Security Guidelines
- **Language:** Python 3.x

## ✅ Key Fixes Applied

- SQL Injection → Parameterized queries
- MD5 hashing → PBKDF2-SHA256 with unique salt
- Hardcoded secrets → Environment variables
- No validation → Strict input validation with regex
- No lockout → Account lockout after 5 failed attempts
- No authorization → Role-based access control (RBAC)
- No logging → Full audit logging with Python logging module

## 🚀 How to View

1. Open `code_review_report.html` in any browser for the full interactive report
2. Compare `vulnerable_login.py` vs `secure_login.py` to see all fixes

## 🏢 Internship Details

- **Organization:** CodeAlpha
- **Domain:** Cybersecurity
- **Task:** Task 3 — Secure Coding Review

## 👤 Author

- GitHub: [Hruday1004](https://github.com/Hruday1004)
