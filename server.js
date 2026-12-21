require('dotenv').config();
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');

const { db, UPLOAD_DIR, logActivity } = require('./src/db');
const {
  generateRsaKeyPair,
  encryptPrivateKey,
  decryptPrivateKey,
  encryptFileBuffer,
  decryptFileBuffer,
} = require('./src/crypto');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MAX_FILE_SIZE_MB = Number(process.env.MAX_FILE_SIZE_MB) || 10;
const MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024;

// Fail-safe ephemeral dev secrets when env vars are not set (warn loudly in logs)
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString('hex');
const MASTER_KEY = process.env.MASTER_KEY || crypto.randomBytes(48).toString('hex');

if (!process.env.JWT_SECRET || !process.env.MASTER_KEY) {
  console.warn(
    '[WARN] JWT_SECRET or MASTER_KEY not set in environment. Using ephemeral generated keys for this process. Set them in .env or your hosting dashboard for persistent encrypted keys and sessions.'
  );
}

const ALLOWED_ROLES = ['Admin', 'Manager', 'Employee'];
const ALLOWED_ACCESS_SCOPES = ['Private', 'Employee', 'Manager', 'Admin'];
const ROLE_RANK = { Employee: 1, Manager: 2, Admin: 3 };

// Allowed MIME types / extensions (broad but blocks dangerous executables)
const BLOCKED_EXTENSIONS = new Set([
  '.exe', '.bat', '.cmd', '.com', '.msi', '.scr', '.pif', '.vbs', '.js', '.jse', '.wsf', '.wsh', '.ps1', '.sh',
]);

app.set('trust proxy', 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        scriptSrc: ["'self'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  })
);

app.use(express.json({ limit: '1mb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again later.' },
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE_BYTES },
});

function sanitizeUser(u) {
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    rsaFingerprint: u.rsa_fingerprint,
    storageQuotaMb: u.storage_quota_mb,
    isActive: Boolean(u.is_active),
    createdAt: u.created_at,
  };
}

function signToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role, email: user.email },
    JWT_SECRET,
    { expiresIn: '24h' }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Authentication required.' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
    if (!user || !user.is_active) {
      return res.status(401).json({ error: 'Account not found or disabled.' });
    }
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session. Please sign in again.' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'You do not have permission to perform this action.' });
    }
    next();
  };
}

function canAccessFile(user, file) {
  if (file.owner_id === user.id) return true;
  if (user.role === 'Admin') return true;
  if (file.access_role === 'Employee' && ROLE_RANK[user.role] >= ROLE_RANK.Employee) return true;
  if (file.access_role === 'Manager' && ROLE_RANK[user.role] >= ROLE_RANK.Manager) return true;
  const share = db
    .prepare('SELECT id FROM file_shares WHERE file_id = ? AND user_id = ?')
    .get(file.id, user.id);
  return Boolean(share);
}

function safeFilename(name) {
  return path.basename(String(name || 'file')).replace(/[\r\n"<>|:*?\\/]/g, '_').slice(0, 180) || 'file';
}

function formatFileRow(f) {
  return {
    id: f.id,
    name: f.original_name,
    mimeType: f.mime_type,
    originalSize: f.original_size,
    encryptedSize: f.encrypted_size,
    sha256Hash: f.sha256_hash,
    ownerId: f.owner_id,
    ownerName: f.owner_name,
    ownerEmail: f.owner_email,
    ownerRole: f.owner_role,
    accessRole: f.access_role,
    createdAt: f.created_at,
  };
}

// Health check
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'thiyal-cloudlive',
    encryption: 'AES-256-GCM + RSA-OAEP-2048 + SHA-256',
    maxFileSizeMb: MAX_FILE_SIZE_MB,
    timestamp: new Date().toISOString(),
  });
});

// Check if initial setup / first user registration
app.get('/api/auth/meta', (_req, res) => {
  const count = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  res.json({
    hasUsers: count > 0,
    maxFileSizeMb: MAX_FILE_SIZE_MB,
  });
});

// Register
app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!name || name.length < 2) {
      return res.status(400).json({ error: 'Please enter your full name (at least 2 characters).' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    // First registered user becomes Admin automatically; subsequent users default to Employee.
    const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
    const role = userCount === 0 ? 'Admin' : 'Employee';

    const passwordHash = await bcrypt.hash(password, 12);
    const { publicKey, privateKey, fingerprint } = generateRsaKeyPair();
    const encPriv = encryptPrivateKey(privateKey, MASTER_KEY);

    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO users (
        id, name, email, password_hash, role,
        rsa_public_key, rsa_private_enc, rsa_private_iv, rsa_private_tag, rsa_private_salt,
        rsa_fingerprint, storage_quota_mb, is_active, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
    `).run(
      id,
      name,
      email,
      passwordHash,
      role,
      publicKey,
      encPriv.encrypted,
      encPriv.iv,
      encPriv.authTag,
      encPriv.salt,
      fingerprint,
      role === 'Admin' ? 500 : 100,
      now
    );

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    logActivity({
      userId: id,
      userEmail: email,
      userRole: role,
      action: 'REGISTER',
      target: email,
      details: `Account created with RSA-2048 key (${fingerprint})`,
    });

    res.status(201).json({ token: signToken(user), user: sanitizeUser(user) });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

// Login
app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    if (!user.is_active) {
      return res.status(403).json({ error: 'This account has been deactivated by an administrator.' });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      logActivity({
        userId: user.id,
        userEmail: user.email,
        userRole: user.role,
        action: 'LOGIN_FAILED',
        target: user.email,
        status: 'error',
        details: 'Invalid password attempt',
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    logActivity({
      userId: user.id,
      userEmail: user.email,
      userRole: user.role,
      action: 'LOGIN',
      target: user.email,
      details: 'Signed in securely',
    });

    res.json({ token: signToken(user), user: sanitizeUser(user) });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Sign in failed. Please try again.' });
  }
});

// Current user profile
app.get('/api/auth/me', authenticate, (req, res) => {
  const usage = db
    .prepare('SELECT COUNT(*) as count, COALESCE(SUM(original_size), 0) as totalBytes FROM files WHERE owner_id = ?')
    .get(req.user.id);
  res.json({
    user: sanitizeUser(req.user),
    usage: {
      ownedFiles: usage.count,
      usedBytes: usage.totalBytes,
    },
  });
});

// Update profile name
app.patch('/api/auth/me', authenticate, (req, res) => {
  const name = String(req.body.name || '').trim();
  if (!name || name.length < 2) {
    return res.status(400).json({ error: 'Name must be at least 2 characters.' });
  }
  db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, req.user.id);
  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  logActivity({
    userId: req.user.id,
    userEmail: req.user.email,
    userRole: req.user.role,
    action: 'PROFILE_UPDATED',
    target: updated.email,
    details: 'Updated display name',
  });
  res.json({ user: sanitizeUser(updated) });
});

// Change password
app.post('/api/auth/change-password', authenticate, async (req, res) => {
  try {
    const currentPassword = String(req.body.currentPassword || '');
    const newPassword = String(req.body.newPassword || '');
    if (newPassword.length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters long.' });
    }
    const ok = await bcrypt.compare(currentPassword, req.user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    const newHash = await bcrypt.hash(newPassword, 12);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, req.user.id);
    logActivity({
      userId: req.user.id,
      userEmail: req.user.email,
      userRole: req.user.role,
      action: 'PASSWORD_CHANGED',
      target: req.user.email,
      details: 'Password updated successfully',
    });
    res.json({ message: 'Password updated successfully.' });
  } catch (err) {
    console.error('Change password error:', err);
    res.status(500).json({ error: 'Could not update password.' });
  }
});

// Dashboard stats
app.get('/api/dashboard', authenticate, (req, res) => {
  const allFiles = db
    .prepare(`
      SELECT f.*, u.name as owner_name, u.email as owner_email, u.role as owner_role
      FROM files f
      JOIN users u ON u.id = f.owner_id
      ORDER BY f.created_at DESC
    `)
    .all();

  const accessible = allFiles.filter((f) => canAccessFile(req.user, f));
  const totalBytes = accessible.reduce((sum, f) => sum + f.original_size, 0);
  const ownedBytes = accessible
    .filter((f) => f.owner_id === req.user.id)
    .reduce((sum, f) => sum + f.original_size, 0);

  const sharedWithMe = db
    .prepare('SELECT COUNT(*) as c FROM file_shares WHERE user_id = ?')
    .get(req.user.id).c;

  res.json({
    accessibleFiles: accessible.length,
    totalBytes,
    ownedBytes,
    quotaBytes: req.user.storage_quota_mb * 1024 * 1024,
    sharedWithMe,
    role: req.user.role,
    encryption: 'AES-256-GCM + RSA-OAEP-2048 + SHA-256',
    recentFiles: accessible.slice(0, 5).map(formatFileRow),
  });
});

// List accessible files
app.get('/api/files', authenticate, (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const typeFilter = String(req.query.type || '').trim().toLowerCase();

  const rows = db
    .prepare(`
      SELECT f.*, u.name as owner_name, u.email as owner_email, u.role as owner_role
      FROM files f
      JOIN users u ON u.id = f.owner_id
      ORDER BY f.created_at DESC
    `)
    .all();

  let files = rows.filter((f) => canAccessFile(req.user, f));

  if (q) {
    files = files.filter(
      (f) =>
        f.original_name.toLowerCase().includes(q) ||
        f.owner_name.toLowerCase().includes(q) ||
        f.sha256_hash.toLowerCase().includes(q)
    );
  }
  if (typeFilter && typeFilter !== 'all') {
    files = files.filter((f) => {
      const m = f.mime_type.toLowerCase();
      if (typeFilter === 'image') return m.startsWith('image/');
      if (typeFilter === 'pdf') return m === 'application/pdf';
      if (typeFilter === 'document') {
        return (
          m.includes('word') ||
          m.includes('document') ||
          m.startsWith('text/') ||
          m.includes('sheet') ||
          m.includes('excel') ||
          m.includes('presentation')
        );
      }
      if (typeFilter === 'archive') {
        return m.includes('zip') || m.includes('tar') || m.includes('rar') || m.includes('7z');
      }
      return true;
    });
  }

  res.json({ files: files.map(formatFileRow) });
});

// Upload & encrypt file
app.post('/api/files', authenticate, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: `File exceeds the ${MAX_FILE_SIZE_MB} MB limit.` });
      }
      return res.status(400).json({ error: err.message });
    }
    if (err) {
      return res.status(400).json({ error: 'Upload failed.' });
    }
    if (!req.file) {
      return res.status(400).json({ error: 'Please select a file to upload.' });
    }

    try {
      const originalName = safeFilename(req.file.originalname);
      const ext = path.extname(originalName).toLowerCase();
      if (BLOCKED_EXTENSIONS.has(ext)) {
        return res.status(400).json({ error: `File type (${ext}) is blocked for security reasons.` });
      }

      const accessRole = ALLOWED_ACCESS_SCOPES.includes(req.body.accessRole)
        ? req.body.accessRole
        : 'Private';

      // Check user quota
      const usedBytes = db
        .prepare('SELECT COALESCE(SUM(original_size), 0) as total FROM files WHERE owner_id = ?')
        .get(req.user.id).total;
      const quotaBytes = req.user.storage_quota_mb * 1024 * 1024;
      if (usedBytes + req.file.size > quotaBytes) {
        return res.status(413).json({
          error: `Storage quota exceeded (${req.user.storage_quota_mb} MB limit).`,
        });
      }

      const encrypted = encryptFileBuffer(req.file.buffer, req.user.rsa_public_key);
      const id = crypto.randomUUID();
      const storageName = `${id}.enc`;
      const storagePath = path.join(UPLOAD_DIR, storageName);

      fs.writeFileSync(storagePath, encrypted.ciphertext);

      const now = new Date().toISOString();
      db.prepare(`
        INSERT INTO files (
          id, original_name, mime_type, original_size, encrypted_size,
          storage_name, iv, auth_tag, encrypted_aes_key, sha256_hash,
          owner_id, access_role, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        originalName,
        req.file.mimetype || 'application/octet-stream',
        req.file.size,
        encrypted.encryptedSize,
        storageName,
        encrypted.iv,
        encrypted.authTag,
        encrypted.encryptedAesKey,
        encrypted.sha256Hash,
        req.user.id,
        accessRole,
        now
      );

      logActivity({
        userId: req.user.id,
        userEmail: req.user.email,
        userRole: req.user.role,
        action: 'UPLOAD',
        target: originalName,
        details: `AES-256-GCM encrypted, access: ${accessRole}, SHA-256: ${encrypted.sha256Hash.slice(0, 12)}…`,
      });

      const inserted = db
        .prepare(`
          SELECT f.*, u.name as owner_name, u.email as owner_email, u.role as owner_role
          FROM files f JOIN users u ON u.id = f.owner_id WHERE f.id = ?
        `)
        .get(id);

      res.status(201).json({ file: formatFileRow(inserted) });
    } catch (uploadErr) {
      console.error('Upload encryption error:', uploadErr);
      res.status(500).json({ error: 'Failed to encrypt and store file.' });
    }
  });
});

// Download, decrypt & verify SHA-256 integrity
app.get('/api/files/:id/download', authenticate, (req, res) => {
  try {
    const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
    if (!file) return res.status(404).json({ error: 'File not found.' });

    if (!canAccessFile(req.user, file)) {
      logActivity({
        userId: req.user.id,
        userEmail: req.user.email,
        userRole: req.user.role,
        action: 'ACCESS_DENIED',
        target: file.original_name,
        status: 'error',
        details: 'Unauthorized download attempt blocked',
      });
      return res.status(403).json({ error: 'You are not authorized to access this file.' });
    }

    const storagePath = path.join(UPLOAD_DIR, file.storage_name);
    if (!fs.existsSync(storagePath)) {
      return res.status(404).json({ error: 'Encrypted file blob is missing on server.' });
    }

    const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(file.owner_id);
    if (!owner) {
      return res.status(500).json({ error: 'File owner record missing.' });
    }

    const ownerPrivateKeyPem = decryptPrivateKey(
      {
        encrypted: owner.rsa_private_enc,
        iv: owner.rsa_private_iv,
        authTag: owner.rsa_private_tag,
        salt: owner.rsa_private_salt,
      },
      MASTER_KEY
    );

    const ciphertext = fs.readFileSync(storagePath);
    const { plainBuffer, actualSha256 } = decryptFileBuffer({
      ciphertext,
      iv: file.iv,
      authTag: file.auth_tag,
      encryptedAesKey: file.encrypted_aes_key,
      expectedSha256: file.sha256_hash,
      ownerPrivateKeyPem,
    });

    logActivity({
      userId: req.user.id,
      userEmail: req.user.email,
      userRole: req.user.role,
      action: 'DOWNLOAD',
      target: file.original_name,
      details: `Decrypted & SHA-256 verified (${actualSha256.slice(0, 12)}…)`,
    });

    res.setHeader('Content-Type', file.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${safeFilename(file.original_name)}"`);
    res.setHeader('X-Content-SHA256', actualSha256);
    res.setHeader('X-Integrity-Verified', 'true');
    res.send(plainBuffer);
  } catch (err) {
    console.error('Download error:', err);
    res.status(500).json({ error: err.message || 'Failed to decrypt file.' });
  }
});

// Verify file integrity without downloading body
app.get('/api/files/:id/verify', authenticate, (req, res) => {
  try {
    const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
    if (!file) return res.status(404).json({ error: 'File not found.' });
    if (!canAccessFile(req.user, file)) {
      return res.status(403).json({ error: 'Not authorized to verify this file.' });
    }

    const storagePath = path.join(UPLOAD_DIR, file.storage_name);
    if (!fs.existsSync(storagePath)) {
      return res.json({ verified: false, reason: 'Encrypted file missing on disk.' });
    }

    const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(file.owner_id);
    const ownerPrivateKeyPem = decryptPrivateKey(
      {
        encrypted: owner.rsa_private_enc,
        iv: owner.rsa_private_iv,
        authTag: owner.rsa_private_tag,
        salt: owner.rsa_private_salt,
      },
      MASTER_KEY
    );

    const ciphertext = fs.readFileSync(storagePath);
    const { actualSha256, integrityVerified } = decryptFileBuffer({
      ciphertext,
      iv: file.iv,
      authTag: file.auth_tag,
      encryptedAesKey: file.encrypted_aes_key,
      expectedSha256: file.sha256_hash,
      ownerPrivateKeyPem,
    });

    res.json({
      verified: integrityVerified,
      expectedSha256: file.sha256_hash,
      actualSha256,
    });
  } catch (err) {
    res.json({ verified: false, reason: err.message });
  }
});

// Update file access scope (owner or Admin)
app.patch('/api/files/:id', authenticate, (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!file) return res.status(404).json({ error: 'File not found.' });
  if (file.owner_id !== req.user.id && req.user.role !== 'Admin') {
    return res.status(403).json({ error: 'Only the file owner or an Admin can update access.' });
  }
  const accessRole = req.body.accessRole;
  if (!ALLOWED_ACCESS_SCOPES.includes(accessRole)) {
    return res.status(400).json({ error: 'Invalid access scope.' });
  }
  db.prepare('UPDATE files SET access_role = ? WHERE id = ?').run(accessRole, file.id);
  logActivity({
    userId: req.user.id,
    userEmail: req.user.email,
    userRole: req.user.role,
    action: 'ACCESS_UPDATED',
    target: file.original_name,
    details: `Access changed to ${accessRole}`,
  });
  const updated = db
    .prepare(`
      SELECT f.*, u.name as owner_name, u.email as owner_email, u.role as owner_role
      FROM files f JOIN users u ON u.id = f.owner_id WHERE f.id = ?
    `)
    .get(file.id);
  res.json({ file: formatFileRow(updated) });
});

// Delete file (owner or Admin)
app.delete('/api/files/:id', authenticate, (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.id);
  if (!file) return res.status(404).json({ error: 'File not found.' });
  if (file.owner_id !== req.user.id && req.user.role !== 'Admin') {
    return res.status(403).json({ error: 'Only the file owner or an Admin can delete this file.' });
  }

  const storagePath = path.join(UPLOAD_DIR, file.storage_name);
  if (fs.existsSync(storagePath)) {
    fs.unlinkSync(storagePath);
  }
  db.prepare('DELETE FROM files WHERE id = ?').run(file.id);

  logActivity({
    userId: req.user.id,
    userEmail: req.user.email,
    userRole: req.user.role,
    action: 'DELETE',
    target: file.original_name,
    details: 'Encrypted file permanently removed',
  });

  res.json({ message: 'File deleted successfully.' });
});

// Activity logs
app.get('/api/logs', authenticate, (req, res) => {
  let logs;
  if (req.user.role === 'Admin') {
    logs = db.prepare('SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT 200').all();
  } else {
    logs = db
      .prepare('SELECT * FROM activity_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 100')
      .all(req.user.id);
  }
  res.json({ logs });
});

// Admin/Manager user list
app.get('/api/users', authenticate, requireRole('Admin', 'Manager'), (_req, res) => {
  const users = db.prepare('SELECT * FROM users ORDER BY created_at DESC').all().map(sanitizeUser);
  res.json({ users });
});

// Admin update user role or status
app.patch('/api/users/:id', authenticate, requireRole('Admin'), (req, res) => {
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found.' });

  const newRole = req.body.role;
  const newActive = req.body.isActive;

  if (newRole !== undefined) {
    if (!ALLOWED_ROLES.includes(newRole)) {
      return res.status(400).json({ error: 'Invalid role.' });
    }
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run(newRole, target.id);
  }
  if (newActive !== undefined) {
    if (target.id === req.user.id && !newActive) {
      return res.status(400).json({ error: 'You cannot deactivate your own account.' });
    }
    db.prepare('UPDATE users SET is_active = ? WHERE id = ?').run(newActive ? 1 : 0, target.id);
  }

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(target.id);
  logActivity({
    userId: req.user.id,
    userEmail: req.user.email,
    userRole: req.user.role,
    action: 'USER_UPDATED',
    target: updated.email,
    details: `Role: ${updated.role}, Active: ${Boolean(updated.is_active)}`,
  });
  res.json({ user: sanitizeUser(updated) });
});

// Static frontend
app.use(express.static(path.join(__dirname, 'public')));

// Fallback to SPA
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found.' });
  }
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

if (process.env.VERCEL) {
  module.exports = app;
} else {
  app.listen(PORT, () => {
    console.log(`Secure Cloud File Storage running at http://localhost:${PORT}`);
  });
}
