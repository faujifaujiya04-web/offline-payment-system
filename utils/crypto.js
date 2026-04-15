const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const AES_KEY = process.env.AES_SECRET_KEY || 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';
const HMAC_KEY = process.env.HMAC_SECRET || 'h1m2a3c4s5e6c7r8e9t0k1e2y3p4a5y6';

/**
 * Generate a secure payment token
 * Uses AES-256-GCM for encryption and HMAC-SHA256 for signing
 */
function generateToken(amount, senderId, receiverId = null) {
  const tokenId = uuidv4();
  const timestamp = new Date().toISOString();
  const nonce = crypto.randomBytes(16).toString('hex');
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(); // 30 days

  // Token payload
  const payload = {
    token_id: tokenId,
    sender_id: senderId,
    receiver_id: receiverId,
    amount: parseFloat(amount),
    timestamp,
    nonce,
    expires_at: expiresAt
  };

  // Encrypt the payload using AES-256-GCM
  const encrypted = encryptPayload(JSON.stringify(payload));

  // Sign the encrypted payload using HMAC-SHA256
  const signature = signData(encrypted.combined);

  return {
    token_id: tokenId,
    sender_id: senderId,
    receiver_id: receiverId,
    amount: parseFloat(amount),
    encrypted_payload: encrypted.combined,
    signature,
    timestamp,
    expires_at: expiresAt,
    nonce
  };
}

/**
 * Encrypt data using AES-256-GCM
 */
function encryptPayload(plaintext) {
  // Derive a 32-byte key from the secret
  const key = crypto.createHash('sha256').update(AES_KEY).digest();
  const iv = crypto.randomBytes(16);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');

  // Combine IV + AuthTag + Encrypted data
  const combined = iv.toString('hex') + ':' + authTag + ':' + encrypted;

  return { combined, iv: iv.toString('hex'), authTag, encrypted };
}

/**
 * Decrypt data using AES-256-GCM
 */
function decryptPayload(combinedData) {
  try {
    const parts = combinedData.split(':');
    if (parts.length !== 3) {
      throw new Error('Invalid encrypted data format');
    }

    const iv = Buffer.from(parts[0], 'hex');
    const authTag = Buffer.from(parts[1], 'hex');
    const encrypted = parts[2];

    const key = crypto.createHash('sha256').update(AES_KEY).digest();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);

    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    return JSON.parse(decrypted);
  } catch (error) {
    console.error('❌ Decryption failed:', error.message);
    return null;
  }
}

/**
 * Sign data using HMAC-SHA256
 */
function signData(data) {
  return crypto.createHmac('sha256', HMAC_KEY).update(data).digest('hex');
}

/**
 * Verify HMAC-SHA256 signature
 */
function verifySignature(data, signature) {
  const expectedSignature = signData(data);
  return crypto.timingSafeEqual(
    Buffer.from(expectedSignature, 'hex'),
    Buffer.from(signature, 'hex')
  );
}

/**
 * Validate a token's structure and integrity
 */
function validateToken(tokenData) {
  const errors = [];

  if (!tokenData.token_id) errors.push('Missing token_id');
  if (!tokenData.encrypted_payload) errors.push('Missing encrypted_payload');
  if (!tokenData.signature) errors.push('Missing signature');
  if (!tokenData.amount || tokenData.amount <= 0) errors.push('Invalid amount');
  if (!tokenData.sender_id) errors.push('Missing sender_id');

  // Verify signature
  if (tokenData.encrypted_payload && tokenData.signature) {
    try {
      const isValidSignature = verifySignature(tokenData.encrypted_payload, tokenData.signature);
      if (!isValidSignature) {
        errors.push('Invalid signature — token may have been tampered with');
      }
    } catch (e) {
      errors.push('Signature verification failed');
    }
  }

  // Decrypt and validate payload
  if (tokenData.encrypted_payload) {
    const decrypted = decryptPayload(tokenData.encrypted_payload);
    if (!decrypted) {
      errors.push('Failed to decrypt token payload');
    } else {
      // Check expiry
      if (new Date(decrypted.expires_at) < new Date()) {
        errors.push('Token has expired');
      }
      // Check amount matches
      if (decrypted.amount !== tokenData.amount) {
        errors.push('Amount mismatch — possible tampering');
      }
    }
  }

  return {
    isValid: errors.length === 0,
    errors,
    decryptedPayload: errors.length === 0 ? decryptPayload(tokenData.encrypted_payload) : null
  };
}

/**
 * Generate a unique redemption ID
 */
function generateRedemptionId() {
  return 'RDM-' + uuidv4().split('-')[0].toUpperCase() + '-' + Date.now().toString(36).toUpperCase();
}

module.exports = {
  generateToken,
  encryptPayload,
  decryptPayload,
  signData,
  verifySignature,
  validateToken,
  generateRedemptionId
};
