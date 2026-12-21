const assert = require('assert');
const crypto = require('crypto');
const {
  generateRsaKeyPair,
  encryptPrivateKey,
  decryptPrivateKey,
  encryptFileBuffer,
  decryptFileBuffer,
  sha256,
} = require('../src/crypto');

console.log('Running cryptographic unit tests...');

const masterKey = crypto.randomBytes(32).toString('hex');
const { publicKey, privateKey, fingerprint } = generateRsaKeyPair();
assert.ok(fingerprint.includes(':'), 'RSA fingerprint formatted correctly');

// 1. Private key encryption/decryption
const encPriv = encryptPrivateKey(privateKey, masterKey);
assert.notStrictEqual(encPriv.encrypted, privateKey, 'Private key must be encrypted');
const decPriv = decryptPrivateKey(encPriv, masterKey);
assert.strictEqual(decPriv, privateKey, 'Decrypted private key matches original');

// 2. Hybrid file encryption/decryption + SHA-256 verification
const sample = Buffer.from('CloudVault AES-256-GCM + RSA-OAEP-2048 + SHA-256 test payload!');
const encrypted = encryptFileBuffer(sample, publicKey);
assert.notDeepStrictEqual(encrypted.ciphertext, sample, 'Ciphertext must differ from plaintext');
assert.strictEqual(encrypted.sha256Hash, sha256(sample), 'SHA-256 hash matches plaintext');

const decrypted = decryptFileBuffer({
  ciphertext: encrypted.ciphertext,
  iv: encrypted.iv,
  authTag: encrypted.authTag,
  encryptedAesKey: encrypted.encryptedAesKey,
  expectedSha256: encrypted.sha256Hash,
  ownerPrivateKeyPem: decPriv,
});
assert.deepStrictEqual(decrypted.plainBuffer, sample, 'Decrypted bytes match original');
assert.strictEqual(decrypted.integrityVerified, true, 'SHA-256 integrity verified');

// 3. Tamper detection
const tampered = Buffer.from(encrypted.ciphertext);
tampered[0] ^= 0xff;
assert.throws(() => {
  decryptFileBuffer({
    ciphertext: tampered,
    iv: encrypted.iv,
    authTag: encrypted.authTag,
    encryptedAesKey: encrypted.encryptedAesKey,
    expectedSha256: encrypted.sha256Hash,
    ownerPrivateKeyPem: decPriv,
  });
}, 'Tampered ciphertext must fail decryption/authentication');

// 4. Unauthorized key rejection
const otherKeys = generateRsaKeyPair();
assert.throws(() => {
  decryptFileBuffer({
    ciphertext: encrypted.ciphertext,
    iv: encrypted.iv,
    authTag: encrypted.authTag,
    encryptedAesKey: encrypted.encryptedAesKey,
    expectedSha256: encrypted.sha256Hash,
    ownerPrivateKeyPem: otherKeys.privateKey,
  });
}, 'Wrong RSA private key must fail to unwrap AES key');

console.log('ALL CRYPTOGRAPHIC TESTS PASSED!');
