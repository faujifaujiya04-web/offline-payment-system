const express = require('express');
const router = express.Router();
const { db } = require('../database');
const { requireAdmin } = require('../middleware/auth');
const { getFraudStats } = require('../utils/fraud');

// ─── Admin Dashboard Page ───────────────────────
router.get('/', requireAdmin, (req, res) => {
  // System-wide stats
  const totalUsers = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'user'").get().count;
  const totalTokens = db.prepare('SELECT COUNT(*) as count FROM tokens').get().count;
  const totalRedeemed = db.prepare("SELECT COUNT(*) as count FROM tokens WHERE status = 'Redeemed'").get().count;
  const totalPending = db.prepare("SELECT COUNT(*) as count FROM tokens WHERE status IN ('Issued', 'Sent', 'Unredeemed')").get().count;
  const totalExpired = db.prepare("SELECT COUNT(*) as count FROM tokens WHERE status = 'Expired'").get().count;
  const totalFailed = db.prepare("SELECT COUNT(*) as count FROM tokens WHERE status IN ('Failed', 'Flagged')").get().count;
  
  const totalIssuedValue = db.prepare('SELECT COALESCE(SUM(amount), 0) as total FROM tokens').get().total;
  const totalRedeemedValue = db.prepare("SELECT COALESCE(SUM(amount), 0) as total FROM tokens WHERE status = 'Redeemed'").get().total;
  const totalPendingValue = db.prepare("SELECT COALESCE(SUM(amount), 0) as total FROM tokens WHERE status IN ('Issued', 'Sent', 'Unredeemed')").get().total;

  // Recent tokens
  const recentTokens = db.prepare(`
    SELECT t.*, 
      s.name as sender_name, s.email as sender_email,
      r.name as receiver_name, r.email as receiver_email
    FROM tokens t
    LEFT JOIN users s ON t.sender_id = s.user_id
    LEFT JOIN users r ON t.receiver_id = r.user_id
    ORDER BY t.created_at DESC LIMIT 15
  `).all();

  // Fraud stats
  const fraudStats = getFraudStats();

  // Top senders
  const topSenders = db.prepare(`
    SELECT u.name, u.email, COUNT(t.id) as token_count, SUM(t.amount) as total_amount
    FROM tokens t
    JOIN users u ON t.sender_id = u.user_id
    GROUP BY t.sender_id
    ORDER BY total_amount DESC
    LIMIT 5
  `).all();

  // Hourly token activity (last 24 hours)
  const hourlyActivity = db.prepare(`
    SELECT 
      strftime('%H', created_at) as hour,
      COUNT(*) as count,
      SUM(amount) as total
    FROM tokens
    WHERE created_at >= datetime('now', '-24 hours')
    GROUP BY strftime('%H', created_at)
    ORDER BY hour
  `).all();

  // Status distribution
  const statusDistribution = db.prepare(`
    SELECT status, COUNT(*) as count, SUM(amount) as total
    FROM tokens
    GROUP BY status
  `).all();

  res.render('admin/dashboard', {
    title: 'Admin Dashboard',
    stats: {
      totalUsers,
      totalTokens,
      totalRedeemed,
      totalPending,
      totalExpired,
      totalFailed,
      totalIssuedValue,
      totalRedeemedValue,
      totalPendingValue,
      redemptionRate: totalTokens > 0 ? ((totalRedeemed / totalTokens) * 100).toFixed(1) : 0
    },
    recentTokens,
    fraudStats,
    topSenders,
    hourlyActivity,
    statusDistribution
  });
});

// ─── Token Management Page ──────────────────────
router.get('/tokens', requireAdmin, (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = 20;
  const offset = (page - 1) * limit;
  const statusFilter = req.query.status || 'all';
  const search = req.query.search || '';

  let whereClause = '1=1';
  const params = [];

  if (statusFilter !== 'all') {
    whereClause += ' AND t.status = ?';
    params.push(statusFilter);
  }

  if (search) {
    whereClause += ' AND (t.token_id LIKE ? OR s.name LIKE ? OR r.name LIKE ?)';
    params.push(`%${search}%`, `%${search}%`, `%${search}%`);
  }

  const total = db.prepare(`
    SELECT COUNT(*) as count FROM tokens t
    LEFT JOIN users s ON t.sender_id = s.user_id
    LEFT JOIN users r ON t.receiver_id = r.user_id
    WHERE ${whereClause}
  `).get(...params).count;

  const tokens = db.prepare(`
    SELECT t.*, 
      s.name as sender_name, s.email as sender_email,
      r.name as receiver_name, r.email as receiver_email
    FROM tokens t
    LEFT JOIN users s ON t.sender_id = s.user_id
    LEFT JOIN users r ON t.receiver_id = r.user_id
    WHERE ${whereClause}
    ORDER BY t.created_at DESC
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset);

  const totalPages = Math.ceil(total / limit);

  res.render('admin/tokens', {
    title: 'Token Management',
    tokens,
    pagination: { page, totalPages, total, limit },
    filters: { status: statusFilter, search }
  });
});

// ─── Fraud Alerts Page ──────────────────────────
router.get('/alerts', requireAdmin, (req, res) => {
  const alerts = db.prepare(`
    SELECT fa.*, u.name as user_name, u.email as user_email
    FROM fraud_alerts fa
    LEFT JOIN users u ON fa.user_id = u.user_id
    ORDER BY fa.created_at DESC
    LIMIT 50
  `).all();

  const fraudStats = getFraudStats();

  res.render('admin/alerts', {
    title: 'Fraud Alerts',
    alerts,
    fraudStats
  });
});

// ─── Users Management Page ──────────────────────
router.get('/users', requireAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT u.*,
      (SELECT COUNT(*) FROM tokens WHERE sender_id = u.user_id) as tokens_issued,
      (SELECT COUNT(*) FROM tokens WHERE receiver_id = u.user_id AND status = 'Redeemed') as tokens_redeemed,
      (SELECT COALESCE(SUM(amount), 0) FROM tokens WHERE sender_id = u.user_id) as total_sent,
      (SELECT COALESCE(SUM(amount), 0) FROM tokens WHERE receiver_id = u.user_id AND status = 'Redeemed') as total_received
    FROM users u
    WHERE u.role = 'user'
    ORDER BY u.created_at DESC
  `).all();

  res.render('admin/users', {
    title: 'User Management',
    users
  });
});

// ═══════════════════════════════════════════════
//  ADMIN API ENDPOINTS
// ═══════════════════════════════════════════════

// ─── Dashboard Stats API ────────────────────────
router.get('/api/stats', requireAdmin, (req, res) => {
  const totalUsers = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'user'").get().count;
  const totalTokens = db.prepare('SELECT COUNT(*) as count FROM tokens').get().count;
  const totalRedeemed = db.prepare("SELECT COUNT(*) as count FROM tokens WHERE status = 'Redeemed'").get().count;
  const totalPending = db.prepare("SELECT COUNT(*) as count FROM tokens WHERE status IN ('Issued', 'Sent', 'Unredeemed')").get().count;
  const totalIssuedValue = db.prepare('SELECT COALESCE(SUM(amount), 0) as total FROM tokens').get().total;
  const totalRedeemedValue = db.prepare("SELECT COALESCE(SUM(amount), 0) as total FROM tokens WHERE status = 'Redeemed'").get().total;

  res.json({
    success: true,
    stats: { totalUsers, totalTokens, totalRedeemed, totalPending, totalIssuedValue, totalRedeemedValue }
  });
});

// ─── Flag Token ─────────────────────────────────
router.post('/api/tokens/:tokenId/flag', requireAdmin, (req, res) => {
  const { tokenId } = req.params;
  const { reason } = req.body;

  const token = db.prepare('SELECT * FROM tokens WHERE token_id = ?').get(tokenId);
  if (!token) {
    return res.status(404).json({ success: false, error: 'Token not found' });
  }

  db.prepare("UPDATE tokens SET status = 'Flagged', fraud_flags = ? WHERE token_id = ?")
    .run(JSON.stringify([...(JSON.parse(token.fraud_flags || '[]')), 'MANUAL_FLAG']), tokenId);

  const { v4: uuidv4 } = require('uuid');
  db.prepare(`
    INSERT INTO fraud_alerts (alert_id, user_id, token_id, alert_type, description, severity)
    VALUES (?, ?, ?, 'MANUAL_FLAG', ?, 'High')
  `).run(uuidv4(), token.sender_id, tokenId, reason || 'Manually flagged by admin');

  res.json({ success: true, message: 'Token flagged successfully' });
});

// ─── Block Token ────────────────────────────────
router.post('/api/tokens/:tokenId/block', requireAdmin, (req, res) => {
  const { tokenId } = req.params;

  db.prepare("UPDATE tokens SET status = 'Failed' WHERE token_id = ?").run(tokenId);

  res.json({ success: true, message: 'Token blocked' });
});

// ─── Resolve Alert ──────────────────────────────
router.post('/api/alerts/:alertId/resolve', requireAdmin, (req, res) => {
  db.prepare('UPDATE fraud_alerts SET is_resolved = 1, resolved_at = CURRENT_TIMESTAMP WHERE alert_id = ?')
    .run(req.params.alertId);

  res.json({ success: true, message: 'Alert resolved' });
});

// ─── Toggle User Active Status ──────────────────
router.post('/api/users/:userId/toggle', requireAdmin, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE user_id = ?').get(req.params.userId);
  if (!user) {
    return res.status(404).json({ success: false, error: 'User not found' });
  }

  db.prepare('UPDATE users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?')
    .run(user.is_active ? 0 : 1, req.params.userId);

  res.json({ success: true, message: `User ${user.is_active ? 'disabled' : 'enabled'}` });
});

module.exports = router;
