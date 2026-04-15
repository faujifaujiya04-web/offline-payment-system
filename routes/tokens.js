const express = require('express');
const router = express.Router();
const QRCode = require('qrcode');
const { v4: uuidv4 } = require('uuid');
const { db } = require('../database');
const { requireAuth } = require('../middleware/auth');
const { generateToken, validateToken, decryptPayload, verifySignature, generateRedemptionId } = require('../utils/crypto');
const { analyzeToken } = require('../utils/fraud');

// ─── Dashboard Page ─────────────────────────────
router.get('/dashboard', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE user_id = ?').get(req.session.user.user_id);
  req.session.user.wallet_balance = user.wallet_balance;

  // Get recent tokens
  const recentIssued = db.prepare(`
    SELECT t.*, u.name as receiver_name FROM tokens t 
    LEFT JOIN users u ON t.receiver_id = u.user_id
    WHERE t.sender_id = ? ORDER BY t.created_at DESC LIMIT 5
  `).all(req.session.user.user_id);

  const recentReceived = db.prepare(`
    SELECT t.*, u.name as sender_name FROM tokens t
    LEFT JOIN users u ON t.sender_id = u.user_id
    WHERE t.receiver_id = ? ORDER BY t.created_at DESC LIMIT 5
  `).all(req.session.user.user_id);

  // Stats
  const stats = {
    totalSent: db.prepare('SELECT COALESCE(SUM(amount), 0) as total FROM tokens WHERE sender_id = ?').get(req.session.user.user_id).total,
    totalReceived: db.prepare("SELECT COALESCE(SUM(amount), 0) as total FROM tokens WHERE receiver_id = ? AND status = 'Redeemed'").get(req.session.user.user_id).total,
    pendingTokens: db.prepare("SELECT COUNT(*) as count FROM tokens WHERE receiver_id = ? AND status = 'Unredeemed'").get(req.session.user.user_id).count,
    issuedCount: db.prepare('SELECT COUNT(*) as count FROM tokens WHERE sender_id = ?').get(req.session.user.user_id).count
  };

  res.render('dashboard', {
    title: 'Wallet',
    user: { ...req.session.user, wallet_balance: user.wallet_balance },
    recentIssued,
    recentReceived,
    stats
  });
});

// ─── Generate Token Page ────────────────────────
router.get('/generate', requireAuth, (req, res) => {
  const user = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?').get(req.session.user.user_id);
  req.session.user.wallet_balance = user.wallet_balance;
  res.render('generate', { title: 'Generate Token', user: { ...req.session.user, wallet_balance: user.wallet_balance } });
});

// ─── Send Token Page (QR Display) ───────────────
router.get('/send/:tokenId', requireAuth, (req, res) => {
  const token = db.prepare('SELECT * FROM tokens WHERE token_id = ? AND sender_id = ?')
    .get(req.params.tokenId, req.session.user.user_id);
  
  if (!token) {
    return res.redirect('/dashboard');
  }

  res.render('send', { title: 'Send Token', token });
});

// ─── Receive Token Page (QR Scanner) ────────────
router.get('/receive', requireAuth, (req, res) => {
  res.render('receive', { title: 'Receive Token' });
});

// ─── Token History Page ─────────────────────────
router.get('/history', requireAuth, (req, res) => {
  const userId = req.session.user.user_id;
  const filter = req.query.filter || 'all';

  let issuedTokens = [];
  let receivedTokens = [];

  if (filter === 'all' || filter === 'issued') {
    issuedTokens = db.prepare(`
      SELECT t.*, u.name as receiver_name FROM tokens t
      LEFT JOIN users u ON t.receiver_id = u.user_id
      WHERE t.sender_id = ? ORDER BY t.created_at DESC
    `).all(userId);
  }

  if (filter === 'all' || filter === 'received') {
    receivedTokens = db.prepare(`
      SELECT t.*, u.name as sender_name FROM tokens t
      LEFT JOIN users u ON t.sender_id = u.user_id
      WHERE t.receiver_id = ? ORDER BY t.created_at DESC
    `).all(userId);
  }

  res.render('history', { title: 'Token History', issuedTokens, receivedTokens, filter });
});

// ═══════════════════════════════════════════════
//  API ENDPOINTS
// ═══════════════════════════════════════════════

// ─── Generate Token (API) ───────────────────────
router.post('/api/tokens/generate', requireAuth, async (req, res) => {
  try {
    const { amount, receiverId } = req.body;
    const parsedAmount = parseFloat(amount);
    const userId = req.session.user.user_id;

    // Validation
    if (!parsedAmount || parsedAmount <= 0) {
      return res.status(400).json({ success: false, error: 'Amount must be greater than ₹0' });
    }

    if (parsedAmount > 50000) {
      return res.status(400).json({ success: false, error: 'Maximum token amount is ₹50,000' });
    }

    // Check balance
    const user = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?').get(userId);
    if (user.wallet_balance < parsedAmount) {
      return res.status(400).json({ success: false, error: `Insufficient balance. Available: ₹${user.wallet_balance.toLocaleString('en-IN')}` });
    }

    // Generate secure token
    const tokenData = generateToken(parsedAmount, userId, receiverId || null);

    // Fraud analysis
    const fraudAssessment = analyzeToken(tokenData, userId);

    if (fraudAssessment.shouldBlock) {
      return res.status(403).json({
        success: false,
        error: 'Transaction blocked by fraud detection system',
        fraudFlags: fraudAssessment.flags
      });
    }

    // Deduct balance from sender
    db.prepare('UPDATE users SET wallet_balance = wallet_balance - ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?')
      .run(parsedAmount, userId);

    // Store token in database
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
    db.prepare(`
      INSERT INTO tokens (token_id, sender_id, receiver_id, amount, encrypted_payload, signature, status, expires_at, fraud_score, fraud_flags)
      VALUES (?, ?, ?, ?, ?, ?, 'Issued', ?, ?, ?)
    `).run(
      tokenData.token_id,
      userId,
      receiverId || null,
      parsedAmount,
      tokenData.encrypted_payload,
      tokenData.signature,
      expiresAt,
      fraudAssessment.fraudScore,
      JSON.stringify(fraudAssessment.flags)
    );

    // Log transaction
    db.prepare(`
      INSERT INTO transaction_log (user_id, action, token_id, amount, details)
      VALUES (?, 'GENERATE_TOKEN', ?, ?, ?)
    `).run(userId, tokenData.token_id, parsedAmount, `Token generated${fraudAssessment.requiresReview ? ' [FLAGGED FOR REVIEW]' : ''}`);

    // Update session balance
    const updatedUser = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?').get(userId);
    req.session.user.wallet_balance = updatedUser.wallet_balance;

    // Generate QR code
    const qrPayload = JSON.stringify({
      token_id: tokenData.token_id,
      sender_id: tokenData.sender_id,
      amount: tokenData.amount,
      encrypted_payload: tokenData.encrypted_payload,
      signature: tokenData.signature,
      timestamp: tokenData.timestamp,
      expires_at: tokenData.expires_at
    });

    const qrCodeDataUrl = await QRCode.toDataURL(qrPayload, {
      width: 400,
      margin: 2,
      color: { dark: '#000000', light: '#ffffff' },
      errorCorrectionLevel: 'M'
    });

    res.json({
      success: true,
      token: {
        token_id: tokenData.token_id,
        amount: parsedAmount,
        status: 'Issued',
        created_at: tokenData.timestamp,
        expires_at: tokenData.expires_at,
        encrypted_payload: tokenData.encrypted_payload,
        signature: tokenData.signature,
        sender_id: tokenData.sender_id
      },
      qrCode: qrCodeDataUrl,
      newBalance: updatedUser.wallet_balance,
      fraudAssessment: fraudAssessment.requiresReview ? {
        score: fraudAssessment.fraudScore,
        flags: fraudAssessment.flags
      } : null
    });

  } catch (error) {
    console.error('Token generation error:', error);
    res.status(500).json({ success: false, error: 'Failed to generate token' });
  }
});

// ─── Receive Token (API) ────────────────────────
router.post('/api/tokens/receive', requireAuth, (req, res) => {
  try {
    const { tokenData } = req.body;
    const receiverId = req.session.user.user_id;

    if (!tokenData) {
      return res.status(400).json({ success: false, error: 'No token data provided' });
    }

    let parsed;
    try {
      parsed = typeof tokenData === 'string' ? JSON.parse(tokenData) : tokenData;
    } catch (e) {
      return res.status(400).json({ success: false, error: 'Invalid token format' });
    }

    // Check if token_id, encrypted_payload, signature exist
    if (!parsed.token_id || !parsed.encrypted_payload || !parsed.signature) {
      return res.status(400).json({ success: false, error: 'Incomplete token data' });
    }

    // Can't receive your own token
    if (parsed.sender_id === receiverId) {
      return res.status(400).json({ success: false, error: 'Cannot receive your own token' });
    }

    // Validate token signature
    const validation = validateToken(parsed);
    if (!validation.isValid) {
      return res.status(400).json({ 
        success: false, 
        error: 'Token validation failed', 
        details: validation.errors 
      });
    }

    // Check if token already exists in DB and is not already received by someone else
    const existingToken = db.prepare('SELECT * FROM tokens WHERE token_id = ?').get(parsed.token_id);
    
    if (existingToken) {
      if (existingToken.status === 'Redeemed') {
        return res.status(400).json({ success: false, error: 'This token has already been redeemed' });
      }
      if (existingToken.receiver_id && existingToken.receiver_id !== receiverId) {
        return res.status(400).json({ success: false, error: 'This token is assigned to another user' });
      }

      // Update existing token with receiver
      db.prepare(`
        UPDATE tokens SET receiver_id = ?, status = 'Unredeemed', sent_at = CURRENT_TIMESTAMP
        WHERE token_id = ?
      `).run(receiverId, parsed.token_id);
    } else {
      // Store new token (received from offline/external source)
      const expiresAt = parsed.expires_at || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
      db.prepare(`
        INSERT INTO tokens (token_id, sender_id, receiver_id, amount, encrypted_payload, signature, status, expires_at, sent_at)
        VALUES (?, ?, ?, ?, ?, ?, 'Unredeemed', ?, CURRENT_TIMESTAMP)
      `).run(
        parsed.token_id,
        parsed.sender_id,
        receiverId,
        parsed.amount,
        parsed.encrypted_payload,
        parsed.signature,
        expiresAt
      );
    }

    // Get sender name
    const sender = db.prepare('SELECT name FROM users WHERE user_id = ?').get(parsed.sender_id);

    // Log
    db.prepare(`
      INSERT INTO transaction_log (user_id, action, token_id, amount, details)
      VALUES (?, 'RECEIVE_TOKEN', ?, ?, ?)
    `).run(receiverId, parsed.token_id, parsed.amount, `Token received from ${sender?.name || 'Unknown'}`);

    res.json({
      success: true,
      message: `Token received: ₹${parsed.amount.toLocaleString('en-IN')} from ${sender?.name || 'Unknown User'}`,
      token: {
        token_id: parsed.token_id,
        amount: parsed.amount,
        sender_name: sender?.name || 'Unknown',
        status: 'Unredeemed'
      }
    });

  } catch (error) {
    console.error('Token receive error:', error);
    res.status(500).json({ success: false, error: 'Failed to receive token' });
  }
});

// ─── Redeem Token (API — Online Phase) ──────────
router.post('/api/tokens/redeem', requireAuth, (req, res) => {
  try {
    const { tokenId } = req.body;
    const receiverId = req.session.user.user_id;

    if (!tokenId) {
      return res.status(400).json({ success: false, error: 'Token ID is required' });
    }

    // Get token from database
    const token = db.prepare('SELECT * FROM tokens WHERE token_id = ?').get(tokenId);

    if (!token) {
      return res.status(404).json({ success: false, error: 'Token not found' });
    }

    // ── Double-spend prevention ──
    if (token.status === 'Redeemed') {
      // Log fraud attempt
      db.prepare(`
        INSERT INTO transaction_log (user_id, action, token_id, amount, details)
        VALUES (?, 'DOUBLE_SPEND_ATTEMPT', ?, ?, 'Attempted to redeem already-redeemed token')
      `).run(receiverId, tokenId, token.amount);

      db.prepare(`
        INSERT INTO fraud_alerts (alert_id, user_id, token_id, alert_type, description, severity)
        VALUES (?, ?, ?, 'DOUBLE_SPEND', 'Attempted to redeem token that was already redeemed', 'Critical')
      `).run(uuidv4(), receiverId, tokenId);

      return res.status(400).json({ 
        success: false, 
        error: '⚠️ Double-spend detected! This token has already been redeemed.',
        redemption_id: token.redemption_id
      });
    }

    if (token.status === 'Failed' || token.status === 'Flagged') {
      return res.status(400).json({ success: false, error: 'This token has been flagged or failed verification' });
    }

    if (token.status === 'Expired') {
      return res.status(400).json({ success: false, error: 'This token has expired' });
    }

    // Verify this user is the receiver
    if (token.receiver_id && token.receiver_id !== receiverId) {
      return res.status(403).json({ success: false, error: 'You are not the intended receiver of this token' });
    }

    // Verify token signature
    const validation = validateToken({
      token_id: token.token_id,
      encrypted_payload: token.encrypted_payload,
      signature: token.signature,
      amount: token.amount,
      sender_id: token.sender_id
    });

    if (!validation.isValid) {
      // Mark as failed
      db.prepare("UPDATE tokens SET status = 'Failed' WHERE token_id = ?").run(tokenId);

      db.prepare(`
        INSERT INTO redemptions (redemption_id, token_id, sender_id, receiver_id, amount, status, error_reason)
        VALUES (?, ?, ?, ?, ?, 'Failed', ?)
      `).run(uuidv4(), tokenId, token.sender_id, receiverId, token.amount, validation.errors.join('; '));

      return res.status(400).json({ 
        success: false, 
        error: 'Token verification failed — possible tampering detected',
        details: validation.errors
      });
    }

    // Check expiry
    if (token.expires_at && new Date(token.expires_at) < new Date()) {
      db.prepare("UPDATE tokens SET status = 'Expired' WHERE token_id = ?").run(tokenId);
      return res.status(400).json({ success: false, error: 'Token has expired' });
    }

    // ── Process redemption (atomic) ──
    const redemptionId = generateRedemptionId();

    const redeemTransaction = db.transaction(() => {
      // Credit receiver's wallet
      db.prepare('UPDATE users SET wallet_balance = wallet_balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?')
        .run(token.amount, receiverId);

      // Mark token as redeemed
      db.prepare(`
        UPDATE tokens SET status = 'Redeemed', receiver_id = ?, redeemed_at = CURRENT_TIMESTAMP, redemption_id = ?
        WHERE token_id = ?
      `).run(receiverId, redemptionId, tokenId);

      // Create redemption record
      db.prepare(`
        INSERT INTO redemptions (redemption_id, token_id, sender_id, receiver_id, amount, status, verified_signature)
        VALUES (?, ?, ?, ?, ?, 'Success', 1)
      `).run(redemptionId, tokenId, token.sender_id, receiverId, token.amount);

      // Log transaction
      db.prepare(`
        INSERT INTO transaction_log (user_id, action, token_id, amount, details)
        VALUES (?, 'REDEEM_TOKEN', ?, ?, ?)
      `).run(receiverId, tokenId, token.amount, `Redeemed successfully. Redemption ID: ${redemptionId}`);
    });

    redeemTransaction();

    // Get updated balance
    const updatedUser = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?').get(receiverId);
    req.session.user.wallet_balance = updatedUser.wallet_balance;

    // Get sender name
    const sender = db.prepare('SELECT name FROM users WHERE user_id = ?').get(token.sender_id);

    res.json({
      success: true,
      message: `✅ ₹${token.amount.toLocaleString('en-IN')} redeemed successfully!`,
      redemption: {
        redemption_id: redemptionId,
        token_id: tokenId,
        amount: token.amount,
        sender_name: sender?.name || 'Unknown',
        redeemed_at: new Date().toISOString()
      },
      newBalance: updatedUser.wallet_balance
    });

  } catch (error) {
    console.error('Redemption error:', error);
    res.status(500).json({ success: false, error: 'Redemption failed. Please try again.' });
  }
});

// ─── Redeem All Pending Tokens ──────────────────
router.post('/api/tokens/redeem-all', requireAuth, (req, res) => {
  try {
    const receiverId = req.session.user.user_id;

    const pendingTokens = db.prepare(`
      SELECT * FROM tokens WHERE receiver_id = ? AND status = 'Unredeemed'
    `).all(receiverId);

    if (pendingTokens.length === 0) {
      return res.json({ success: true, message: 'No pending tokens to redeem', results: [] });
    }

    const results = [];

    for (const token of pendingTokens) {
      try {
        const validation = validateToken({
          token_id: token.token_id,
          encrypted_payload: token.encrypted_payload,
          signature: token.signature,
          amount: token.amount,
          sender_id: token.sender_id
        });

        if (!validation.isValid) {
          db.prepare("UPDATE tokens SET status = 'Failed' WHERE token_id = ?").run(token.token_id);
          results.push({ token_id: token.token_id, amount: token.amount, success: false, error: 'Validation failed' });
          continue;
        }

        const redemptionId = generateRedemptionId();

        const redeemTransaction = db.transaction(() => {
          db.prepare('UPDATE users SET wallet_balance = wallet_balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?')
            .run(token.amount, receiverId);

          db.prepare(`
            UPDATE tokens SET status = 'Redeemed', redeemed_at = CURRENT_TIMESTAMP, redemption_id = ?
            WHERE token_id = ?
          `).run(redemptionId, token.token_id);

          db.prepare(`
            INSERT INTO redemptions (redemption_id, token_id, sender_id, receiver_id, amount, status, verified_signature)
            VALUES (?, ?, ?, ?, ?, 'Success', 1)
          `).run(redemptionId, token.token_id, token.sender_id, receiverId, token.amount);
        });

        redeemTransaction();
        results.push({ token_id: token.token_id, amount: token.amount, success: true, redemption_id: redemptionId });
      } catch (err) {
        results.push({ token_id: token.token_id, amount: token.amount, success: false, error: err.message });
      }
    }

    const updatedUser = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?').get(receiverId);
    req.session.user.wallet_balance = updatedUser.wallet_balance;

    const totalRedeemed = results.filter(r => r.success).reduce((sum, r) => sum + r.amount, 0);

    res.json({
      success: true,
      message: `Redeemed ${results.filter(r => r.success).length}/${pendingTokens.length} tokens (₹${totalRedeemed.toLocaleString('en-IN')})`,
      results,
      newBalance: updatedUser.wallet_balance
    });
  } catch (error) {
    console.error('Bulk redemption error:', error);
    res.status(500).json({ success: false, error: 'Bulk redemption failed' });
  }
});

// ─── Token History (API) ────────────────────────
router.get('/api/tokens/history', requireAuth, (req, res) => {
  const userId = req.session.user.user_id;

  const issued = db.prepare(`
    SELECT t.*, u.name as receiver_name FROM tokens t
    LEFT JOIN users u ON t.receiver_id = u.user_id
    WHERE t.sender_id = ? ORDER BY t.created_at DESC
  `).all(userId);

  const received = db.prepare(`
    SELECT t.*, u.name as sender_name FROM tokens t
    LEFT JOIN users u ON t.sender_id = u.user_id
    WHERE t.receiver_id = ? ORDER BY t.created_at DESC
  `).all(userId);

  res.json({ success: true, issued, received });
});

// ─── Sync Tokens (API) ─────────────────────────
router.post('/api/tokens/sync', requireAuth, (req, res) => {
  const userId = req.session.user.user_id;

  // Get current state
  const user = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?').get(userId);
  
  const pendingTokens = db.prepare(`
    SELECT token_id, amount, status FROM tokens WHERE receiver_id = ? AND status = 'Unredeemed'
  `).all(userId);

  const recentRedemptions = db.prepare(`
    SELECT * FROM redemptions WHERE receiver_id = ? ORDER BY redeemed_at DESC LIMIT 10
  `).all(userId);

  req.session.user.wallet_balance = user.wallet_balance;

  res.json({
    success: true,
    wallet_balance: user.wallet_balance,
    pending_tokens: pendingTokens,
    recent_redemptions: recentRedemptions,
    synced_at: new Date().toISOString()
  });
});

// ─── Get QR Code for Token ──────────────────────
router.get('/api/tokens/:tokenId/qr', requireAuth, async (req, res) => {
  try {
    const token = db.prepare('SELECT * FROM tokens WHERE token_id = ? AND sender_id = ?')
      .get(req.params.tokenId, req.session.user.user_id);
    
    if (!token) {
      return res.status(404).json({ success: false, error: 'Token not found' });
    }

    const qrPayload = JSON.stringify({
      token_id: token.token_id,
      sender_id: token.sender_id,
      amount: token.amount,
      encrypted_payload: token.encrypted_payload,
      signature: token.signature,
      timestamp: token.created_at,
      expires_at: token.expires_at
    });

    const qrCode = await QRCode.toDataURL(qrPayload, {
      width: 400,
      margin: 2,
      errorCorrectionLevel: 'M'
    });

    res.json({ success: true, qrCode });
  } catch (error) {
    console.error('QR generation error:', error);
    res.status(500).json({ success: false, error: 'Failed to generate QR code' });
  }
});

module.exports = router;
