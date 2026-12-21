const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const isVercel = Boolean(process.env.VERCEL);
const DATA_DIR = path.resolve(process.env.DATA_DIR || (isVercel ? '/tmp/data' : './data'));
const UPLOAD_DIR = path.resolve(process.env.UPLOAD_DIR || (isVercel ? '/tmp/storage' : './storage'));

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const DB_PATH = path.join(DATA_DIR, 'cloudvault.sqlite');
const db = new DatabaseSync(DB_PATH);

db.exec('PRAGMA foreign_keys = ON;');
db.exec('PRAGMA journal_mode = WAL;');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('Admin', 'Manager', 'Employee')),
    rsa_public_key TEXT NOT NULL,
    rsa_private_enc TEXT NOT NULL,
    rsa_private_iv TEXT NOT NULL,
    rsa_private_tag TEXT NOT NULL,
    rsa_private_salt TEXT NOT NULL,
    rsa_fingerprint TEXT NOT NULL,
    storage_quota_mb INTEGER NOT NULL DEFAULT 100,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    original_size INTEGER NOT NULL,
    encrypted_size INTEGER NOT NULL,
    storage_name TEXT NOT NULL,
    iv TEXT NOT NULL,
    auth_tag TEXT NOT NULL,
    encrypted_aes_key TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    access_role TEXT NOT NULL CHECK (access_role IN ('Private', 'Employee', 'Manager', 'Admin')),
    created_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS file_shares (
    id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    permission TEXT NOT NULL CHECK (permission IN ('view', 'download')) DEFAULT 'download',
    created_at TEXT NOT NULL,
    UNIQUE(file_id, user_id),
    FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS activity_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    user_email TEXT,
    user_role TEXT,
    action TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL DEFAULT 'success',
    details TEXT,
    created_at TEXT NOT NULL
  );
`);

function logActivity({ userId = null, userEmail = null, userRole = null, action, target = null, status = 'success', details = null }) {
  const id = require('crypto').randomUUID();
  const stmt = db.prepare(`
    INSERT INTO activity_logs (id, user_id, user_email, user_role, action, target, status, details, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(id, userId, userEmail, userRole, action, target, status, details, new Date().toISOString());
}

module.exports = {
  db,
  DB_PATH,
  DATA_DIR,
  UPLOAD_DIR,
  logActivity,
};
