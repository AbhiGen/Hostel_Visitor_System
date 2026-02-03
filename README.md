# 🔐 Secure Hostel Visitor Entry & Verification System

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-2.x-green.svg)](https://flask.palletsprojects.com/)
[![Security](https://img.shields.io/badge/Security-NIST%20SP%20800--63--2-red.svg)](https://csrc.nist.gov/publications/detail/sp/800-63/2/final)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A **zero-trust, defense-in-depth** hostel visitor management system implementing application-layer cryptography, multi-factor authentication, role-based access control, and digital signatures compliant with **NIST SP 800-63-2** E-Authentication guidelines.

> **Security Domain:** Identity & Access Management (IAM), Data Protection, Cloud Security  
> **Compliance:** NIST SP 800-63-2 Level 3 (MFA), OWASP Top 10 (2021)  
> **Architecture:** Zero-Trust Application-Level Security

---

## 📌 Problem Statement

### Security Challenges in Manual Hostel Visitor Management

Traditional hostel visitor systems face critical vulnerabilities:

- **🚨 PII Exposure:** Visitor information (names, phone numbers, purpose) stored in plaintext registers
- **🔓 No Authentication:** Identity spoofing and fraudulent visitor requests
- **⚠️ Weak Authorization:** Lack of role-based controls enables privilege escalation
- **📝 No Audit Trail:** Cannot track who approved entries or investigate security incidents
- **🔐 Data Tampering:** Approval records can be modified without detection
- **⚖️ Regulatory Non-Compliance:** Violates GDPR, FERPA, and institutional data protection policies

### Solution: Defense-in-Depth Security Model

This project implements **CIA triad principles** with **zero-trust architecture**:

✅ **Confidentiality** → AES-256-CBC encryption + RSA-2048-OAEP key wrapping  
✅ **Integrity** → RSA-PSS digital signatures with timestamp binding  
✅ **Authentication** → SHA-256 password hashing + time-bound OTP (MFA)  
✅ **Authorization** → Programmatic RBAC with least-privilege enforcement  
✅ **Non-Repudiation** → Cryptographic signatures prevent approval denial  

**Key Principle:** All security logic at **application layer** (Firebase = storage only, no Firebase Auth SDK)

---

## 🎯 Security Features

### Authentication & Identity Management
- **🔑 Single-Factor Authentication (SFA)**
  - SHA-256 password hashing with 128-bit salt (CSPRNG)
  - Salt stored with hash format: `salt:hash`
  - Prevents rainbow table attacks

- **🔐 Multi-Factor Authentication (MFA)**
  - 6-digit OTP generated via `secrets` module (CSPRNG)
  - Time-bound validity (5-minute expiry)
  - Single-use OTP (removed from session after verification)
  - Out-of-band delivery via SMTP (email)
  - **Compliance:** NIST SP 800-63-2 Level 3

### Authorization & Access Control
- **🛡️ Role-Based Access Control (RBAC)**
  - Programmatic ACL enforcement on every route
  - 3 roles: Student, Security, Warden
  - Least-privilege principle (deny-by-default)
  - Ownership verification (horizontal access control)

### Cryptography & Data Protection
- **🔒 Hybrid Encryption (AES + RSA)**
  - **AES-256-CBC:** Visitor data encryption (random IV per encryption)
  - **RSA-2048-OAEP:** Secure AES key wrapping (SHA-256 MGF1)
  - **PKCS#7 Padding:** Block cipher alignment
  - Only Security role can decrypt (key wrapping ensures confidentiality)

- **✍️ Digital Signatures (Non-Repudiation)**
  - **RSA-2048-PSS:** Probabilistic signature scheme
  - **SHA-256 Hash:** Message digest before signing
  - Timestamp + Request ID binding (prevents replay attacks)
  - Warden verifies using Security's public key

### Session & State Management
- **🍪 Secure Sessions**
  - Flask signed cookies (HMAC-SHA256)
  - 256-bit secret key (CSPRNG-generated)
  - Server-side role validation on every request
  - HTTP-only cookies (prevents XSS)

### Encoding & Storage
- **📦 Base64 Encoding**
  - Encrypted binary data safely stored as text
  - IV prepended to ciphertext before encoding
  - Signature stored as Base64 string

---

## 🧰 Tech Stack

### Backend
- Python 3
- Flask

### Database
- Firebase Firestore  
  *(Used strictly for secure data storage — no auth logic in Firebase rules)*

### Frontend (Demo Purpose)
- HTML
- Minimal CSS
- Flask `render_template()`

### Security Libraries
- `hashlib` – Password hashing with salt
- `secrets` – Secure OTP & salt generation
- `cryptography` – AES, RSA, Digital Signatures
- `base64` – Encoding & decoding encrypted data

---

## 🔐 System Roles (Subjects)

| Role     | Description |
|--------|------------|
| Student | Requests visitor entry |
| Security | Approves or rejects visitor requests |
| Warden | Verifies authenticity of approvals |

---

## 📁 System Resources (Objects)

| Resource | Description |
|--------|------------|
| Visitor Request | Student-submitted entry request |
| Approval Record | Security approval with signature |
| Verification Log | Warden verification record |

---

## 🔄 Complete Workflow

### 1️⃣ User Registration (Password Security)
```
User Input → Check Uniqueness → Generate 16-byte Salt (CSPRNG)
  ↓
SHA-256(password + salt) → Store "salt:hash" in Firebase
  ↓
Redirect to Login
```
**Security Controls:** Unique salt per user, password never stored plaintext

### 2️⃣ Authentication (SFA + MFA)
```
Username + Password → Retrieve User Record
  ↓
Extract Salt → Recompute Hash → Compare (SFA ✓)
  ↓
Generate 6-digit OTP (secrets.choice) → Send Email via SMTP
  ↓
User Enters OTP → Validate + Check Expiry (5 min)
  ↓
Create Authenticated Session → Redirect to Role-Based Dashboard
```
**Security Controls:** Time-bound OTP, single-use, CSPRNG generation, separate pending/authenticated sessions

### 3️⃣ Visitor Request Submission (Hybrid Encryption)
```
Student Submits Form
  ↓
Generate 256-bit AES Key (os.urandom(32))
  ↓
AES-256-CBC Encrypt: visitor_name|phone|purpose|date
  - Random 128-bit IV
  - PKCS#7 padding
  - Base64 encode (IV || ciphertext)
  ↓
RSA-OAEP Encrypt AES Key (Security's Public Key)
  - Base64 encode encrypted key
  ↓
Store in Firebase:
  • encrypted_payload (AES ciphertext)
  • encrypted_aes_key (RSA-wrapped key)
  • plaintext metadata (for student's view only)
```
**Security Controls:** Only Security can decrypt, random IV prevents pattern analysis

### 4️⃣ Security Approval (Digital Signature)
```
Security Reviews Request → Clicks "Approve"
  ↓
Construct Message: "APPROVED|request_id|username|timestamp"
  ↓
RSA-PSS Sign Message (Security's Private Key)
  - SHA-256 hash
  - MAX_LENGTH salt
  - Base64 encode signature
  ↓
Update Firebase:
  • campus_status: "approved"
  • digital_signature
  • signature_message
  • approval_timestamp
```
**Security Controls:** Timestamp prevents replay, signature proves authenticity

### 5️⃣ Warden Verification (Signature Validation)
```
Warden Views Approved Requests
  ↓
For Each Request:
  Retrieve digital_signature + signature_message
  ↓
Verify Signature (Security's Public Key)
  - Base64 decode signature
  - RSA-PSS verify with SHA-256
  ↓
Display Result: "Verified ✓" or "Invalid ✗"
  ↓
Warden Decides on Hostel Stay Approval
```
**Security Controls:** Cryptographic integrity check, tampered messages fail verification

### 6️⃣ Access Control Enforcement (Every Route)
```
User Requests Protected Resource
  ↓
Check Session Exists → Extract Role
  ↓
Compare Role with Required Role
  ↓
[Mismatch] → Render access_denied.html (403)
  ↓
[Match] → Verify Ownership (if applicable)
  ↓
Return Authorized Response
```
**Security Controls:** Session-based auth, role-based authz, ownership checks

---

## 🔐 Access Control Model (ACL)

| Role ↓ / Resource → | Visitor Request | Approval Record | Verification Log |
|-------------------|-----------------|----------------|------------------|
| Student | Create / View | View | ❌ |
| Security | View | Create | ❌ |
| Warden | View | View | Verify |

✔ Enforced programmatically in Flask routes

---

## 🔬 Cryptographic Techniques Used

| Technique | Algorithm | Purpose | Standard |
|-----------|-----------|---------|----------|
| **Password Hashing** | SHA-256 + Salt | Credential storage | NIST FIPS 180-4 |
| **Symmetric Encryption** | AES-256-CBC | Visitor data encryption | NIST FIPS 197 |
| **Asymmetric Encryption** | RSA-2048-OAEP | AES key wrapping | PKCS#1 v2.2 |
| **Digital Signature** | RSA-2048-PSS | Approval authenticity | PKCS#1 v2.1 |
| **Session Signing** | HMAC-SHA256 | Cookie integrity | NIST FIPS 198-1 |
| **Random Generation** | CSPRNG (secrets) | OTP, salt, IV, keys | Python stdlib |
| **Encoding** | Base64 | Binary-to-text | RFC 4648 |

### Key Security Properties
- **AES-256-CBC:** 256-bit key, random IV per encryption, PKCS#7 padding
- **RSA-2048:** 112-bit security strength, OAEP prevents chosen-ciphertext attacks
- **RSA-PSS:** Probabilistic padding prevents signature forgery
- **SHA-256:** One-way hash function (computationally infeasible to reverse)
- **CSPRNG:** Cryptographically secure randomness (not `random` module)

---

## 🛡️ Security Architecture

### Defense-in-Depth Layers
1. **Perimeter:** Multi-factor authentication (OTP)
2. **Network:** HTTPS/TLS (production requirement)
3. **Application:** RBAC, session validation, input validation
4. **Data:** Encryption at rest (application-layer), encrypted before Firebase
5. **Audit:** Digital signatures provide non-repudiation trail

### Zero-Trust Principles
- ❌ **No Firebase Authentication SDK** (all auth logic in application)
- ✅ **Application-layer encryption** (data encrypted before cloud storage)
- ✅ **Every request validated** (authentication + authorization + ownership)
- ✅ **No implicit trust** of database or cloud provider

### Threat Mitigation

| Threat | Mitigation |
|--------|------------|
| **Credential Stuffing** | SHA-256 + unique salt, MFA required |
| **Brute-Force** | Time-bound OTP (5 min), single-use |
| **Session Hijacking** | HMAC-signed cookies, server-side validation |
| **Privilege Escalation** | Programmatic RBAC on every route |
| **Database Compromise** | Application-layer encryption (AES-256) |
| **MITM Attacks** | RSA key wrapping, HTTPS/TLS (production) |
| **Approval Tampering** | RSA-PSS digital signatures |
| **Replay Attacks** | Timestamp in signed message |
| **SQL Injection** | NoSQL (Firestore), parameterized queries |
| **XSS** | Jinja2 auto-escaping (enabled by default) |

---

## 📊 Security Compliance

### NIST SP 800-63-2 (E-Authentication)
- ✅ **Level 2 (SFA):** Password hashing with 128-bit salt
- ✅ **Level 3 (MFA):** Out-of-band OTP (email), time-bound, CSPRNG

### OWASP Top 10 (2021) Mitigations
- ✅ **A01 (Broken Access Control):** RBAC, session validation, ownership checks
- ✅ **A02 (Cryptographic Failures):** AES-256, RSA-2048, SHA-256
- ✅ **A03 (Injection):** Firestore parameterized queries
- ✅ **A07 (Auth Failures):** MFA, secure sessions, password hashing
- ✅ **A08 (Data Integrity):** Digital signatures (RSA-PSS)

---
