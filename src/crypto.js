const crypto = require('crypto');

const MASTER_SALT = 'thiyal-cloudlive-rsa-vault-v1';

/**
 * Derive a 256-bit AES key from a secret string using PBKDF2-SHA256.
 */
function deriveKey(secret, salt) {
  return crypto.pbkdf2Sync(secret, salt, 100000, 32, 'sha256');
}

/**
 * Generate a 2048-bit RSA key pair and return PEM strings + SHA-256 fingerprint.
 */
function generateRsaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const fingerprint = crypto
    .createHash('sha256')
    .update(publicKey)
    .digest('hex')
    .slice(0, 16)
    .toUpperCase()
    .match(/.{1,4}/g)
    .join(':');
  return { publicKey, privateKey, fingerprint };
}

/**
 * Encrypt an RSA private key PEM with AES-256-GCM using the server MASTER_KEY.
 * This keeps private keys encrypted at rest in the database.
 */
function encryptPrivateKey(privateKeyPem, masterKey) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(masterKey || MASTER_SALT, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(privateKeyPem, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    encrypted: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    salt: salt.toString('base64'),
  };
}

/**
 * Decrypt an RSA private key PEM from AES-256-GCM storage.
 */
function decryptPrivateKey(record, masterKey) {
  const salt = Buffer.from(record.salt, 'base64');
  const iv = Buffer.from(record.iv, 'base64');
  const authTag = Buffer.from(record.authTag, 'base64');
  const encrypted = Buffer.from(record.encrypted, 'base64');
  const key = deriveKey(masterKey || MASTER_SALT, salt);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

/**
 * Compute SHA-256 hex digest of a Buffer.
 */
function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

/**
 * Encrypt file bytes using hybrid cryptography:
 * 1. Generate a random 256-bit AES-GCM key and 12-byte IV.
 * 2. Encrypt the file buffer with AES-256-GCM (produces ciphertext + authTag).
 * 3. Compute SHA-256 integrity hash of the original plaintext file.
 * 4. Wrap (encrypt) the AES key with the owner's RSA-OAEP-2048 (SHA-256) public key.
 */
function encryptFileBuffer(plainBuffer, ownerPublicKeyPem) {
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const sha256Hash = sha256(plainBuffer);

  const encryptedAesKey = crypto.publicEncrypt(
    {
      key: ownerPublicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    aesKey
  );

  return {
    ciphertext,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    encryptedAesKey: encryptedAesKey.toString('base64'),
    sha256Hash,
    encryptedSize: ciphertext.length,
  };
}

/**
 * Decrypt file bytes using hybrid cryptography and verify SHA-256 integrity.
 */
function decryptFileBuffer({
  ciphertext,
  iv,
  authTag,
  encryptedAesKey,
  expectedSha256,
  ownerPrivateKeyPem,
}) {
  const aesKey = crypto.privateDecrypt(
    {
      key: ownerPrivateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    Buffer.from(encryptedAesKey, 'base64')
  );

  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(authTag, 'base64'));
  const plainBuffer = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

  const actualSha256 = sha256(plainBuffer);
  if (expectedSha256 && actualSha256 !== expectedSha256) {
    throw new Error('SHA-256 integrity check failed: file may have been tampered with.');
  }

  return { plainBuffer, actualSha256, integrityVerified: actualSha256 === expectedSha256 };
}

module.exports = {
  generateRsaKeyPair,
  encryptPrivateKey,
  decryptPrivateKey,
  sha256,
  encryptFileBuffer,
  decryptFileBuffer,
};
