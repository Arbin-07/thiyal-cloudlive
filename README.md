# CloudVault — Secure Cloud File Storage Using AES Encryption

A full-stack secure cloud file storage web application featuring **AES-256-GCM** file encryption, **RSA-OAEP-2048** key exchange, **SHA-256** integrity verification, role-based access control (**Admin**, **Manager**, **Employee**), and a modern responsive dashboard.

> The original single-file client-side prototype is preserved at [`cloud.html`](./cloud.html).

## Features

- **Secure Authentication & Authorization**: Registration, login, bcrypt password hashing (12 salt rounds), JWT session tokens, rate limiting, and Helmet security headers.
- **Hybrid Cryptography**:
  - **AES-256-GCM**: Every uploaded file is encrypted with a unique random 256-bit key and 96-bit IV.
  - **RSA-OAEP-2048 (SHA-256)**: Each file's AES key is wrapped with the owner's 2048-bit RSA public key.
  - **Private Key Protection**: User RSA private keys are encrypted at rest with AES-256-GCM using the server `MASTER_KEY` and PBKDF2-SHA256.
  - **SHA-256 Integrity Verification**: Computed at upload and automatically verified on every download (plus on-demand **Verify** action).
- **Role-Based Access Control (RBAC)**:
  - **Admin**: Manage user roles, access all files, view full audit logs.
  - **Manager**: View user directory, access `Manager` / `Employee` / own files.
  - **Employee**: Upload/manage own files and access files shared with `Employee` scope.
- **Modern Responsive UI**:
  - Clean login & registration pages with password visibility toggle.
  - Dashboard overview with storage quota bar and recent uploads.
  - Drag-and-drop encrypted file upload with size/type validation.
  - Live search, file type filtering, SHA-256 badges, and confirmation modals.
  - Activity audit log and profile/security settings with RSA key fingerprint display.

## Tech Stack

- **Frontend**: HTML5, CSS3, Vanilla JavaScript (zero build step)
- **Backend**: Node.js (`>=22.5`), Express.js, Helmet, express-rate-limit, Multer
- **Database**: SQLite via Node.js built-in `node:sqlite`
- **Cryptography & Auth**: Node.js `crypto` (AES-256-GCM, RSA-OAEP-2048, PBKDF2-SHA256, SHA-256), `bcryptjs`, `jsonwebtoken`

## Local Setup

1. Install dependencies:
   ```bash
   npm install
   ```
2. Create your environment file from `.env.example`:
   ```bash
   cp .env.example .env
   ```
   Set strong random values for `JWT_SECRET` and `MASTER_KEY`.
3. Start the server:
   ```bash
   npm start
   ```
4. Open `http://localhost:3000`. The first user to register is automatically assigned the **Admin** role.

## Security Notes

- Never commit `.env`, `data/`, or `storage/` to GitHub (already excluded in `.gitignore`).
- On free hosting without a persistent disk, uploaded files and SQLite data reset on redeploy/restart. For persistent cloud storage in production, attach a persistent disk (e.g., Render Disk or Railway Volume) or use managed object storage + PostgreSQL.

## Deployment (Render)

This repository includes a [`render.yaml`](./render.yaml) blueprint:

1. Push the repository to GitHub.
2. Go to [Render](https://render.com) → **New** → **Blueprint** and select your GitHub repo (`Arbin-07/thiyal-cloudlive`).
3. Render automatically generates `JWT_SECRET` and `MASTER_KEY` and deploys with HTTPS enabled.
