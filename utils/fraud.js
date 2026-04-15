const { db } = require('../database');
const { v4: uuidv4 } = require('uuid');

/**
 * AI-powered Fraud Detection Engine
 * Analyzes token generation and redemption patterns to detect fraud
 */

const RULES = {
  VELOCITY_WINDOW_MS: 60 * 1000,        // 1 minute window
  VELOCITY_MAX_TOKENS: 5,                // Max tokens in window
  HIGH_VALUE_THRESHOLD: 10000,           // ₹10,000
  RAPID_SMALL_THRESHOLD: 100,            // ₹100 threshold for structuring
  RAPID_SMALL_COUNT: 10,                 // 10 small tokens = suspicious
  GEO_DISTANCE_THRESHOLD_KM: 500,       // 500km
  GEO_TIME_THRESHOLD_HOURS: 1,          // 1 hour
  DAILY_LIMIT: 50000,                    // ₹50,000 daily limit
};

/**
 * Run all fraud checks on a token
 * Returns a fraud assessment with score and flags
 */
function analyzeToken(tokenData, userId) {
  const flags = [];
  let totalScore = 0;

  // Check 1: Velocity — too many tokens in short time
  const velocityResult = checkVelocity(userId);
  if (velocityResult.flagged) {
    flags.push(velocityResult);
    totalScore += velocityResult.score;
  }

  // Check 2: High value token
  const highValueResult = checkHighValue(tokenData.amount);
  if (highValueResult.flagged) {
    flags.push(highValueResult);
    totalScore += highValueResult.score;
  }

  // Check 3: Structuring (many small tokens)
  const structuringResult = checkStructuring(userId);
  if (structuringResult.flagged) {
    flags.push(structuringResult);
    totalScore += structuringResult.score;
  }

  // Check 4: Daily limit exceeded
  const dailyResult = checkDailyLimit(userId, tokenData.amount);
  if (dailyResult.flagged) {
    flags.push(dailyResult);
    totalScore += dailyResult.score;
  }

  // Check 5: Duplicate pattern (same amount to same receiver)
  const duplicateResult = checkDuplicate(userId, tokenData.amount, tokenData.receiver_id);
  if (duplicateResult.flagged) {
    flags.push(duplicateResult);
    totalScore += duplicateResult.score;
  }

  // Normalize score to 0-1
  const normalizedScore = Math.min(totalScore / 100, 1.0);

  // Determine severity
  let severity = 'Low';
  if (normalizedScore >= 0.8) severity = 'Critical';
  else if (normalizedScore >= 0.6) severity = 'High';
  else if (normalizedScore >= 0.3) severity = 'Medium';

  const assessment = {
    fraudScore: normalizedScore,
    severity,
    flags: flags.map(f => f.type),
    details: flags,
    shouldBlock: normalizedScore >= 0.8,
    requiresReview: normalizedScore >= 0.5,
    timestamp: new Date().toISOString()
  };

  // Store alert if flagged
  if (flags.length > 0) {
    storeAlert(userId, tokenData.token_id, assessment);
  }

  return assessment;
}

/**
 * Check 1: Velocity — too many tokens generated in short window
 */
function checkVelocity(userId) {
  const windowStart = new Date(Date.now() - RULES.VELOCITY_WINDOW_MS).toISOString();
  
  const recentTokens = db.prepare(`
    SELECT COUNT(*) as count FROM tokens 
    WHERE sender_id = ? AND created_at >= ?
  `).get(userId, windowStart);

  if (recentTokens.count >= RULES.VELOCITY_MAX_TOKENS) {
    return {
      flagged: true,
      type: 'VELOCITY_BREACH',
      description: `User generated ${recentTokens.count} tokens in the last minute (limit: ${RULES.VELOCITY_MAX_TOKENS})`,
      score: 30,
      severity: 'High'
    };
  }

  return { flagged: false };
}

/**
 * Check 2: High value token
 */
function checkHighValue(amount) {
  if (amount >= RULES.HIGH_VALUE_THRESHOLD) {
    return {
      flagged: true,
      type: 'HIGH_VALUE',
      description: `Token amount ₹${amount.toLocaleString('en-IN')} exceeds threshold ₹${RULES.HIGH_VALUE_THRESHOLD.toLocaleString('en-IN')}`,
      score: 20,
      severity: 'Medium'
    };
  }

  return { flagged: false };
}

/**
 * Check 3: Structuring — many small tokens (money laundering pattern)
 */
function checkStructuring(userId) {
  const windowStart = new Date(Date.now() - 10 * 60 * 1000).toISOString(); // 10 min window
  
  const smallTokens = db.prepare(`
    SELECT COUNT(*) as count FROM tokens 
    WHERE sender_id = ? AND amount <= ? AND created_at >= ?
  `).get(userId, RULES.RAPID_SMALL_THRESHOLD, windowStart);

  if (smallTokens.count >= RULES.RAPID_SMALL_COUNT) {
    return {
      flagged: true,
      type: 'STRUCTURING',
      description: `${smallTokens.count} small tokens (≤₹${RULES.RAPID_SMALL_THRESHOLD}) in 10 minutes — possible structuring`,
      score: 40,
      severity: 'High'
    };
  }

  return { flagged: false };
}

/**
 * Check 4: Daily spending limit
 */
function checkDailyLimit(userId, newAmount) {
  const todayStart = new Date();
  todayStart.setHours(0, 0, 0, 0);

  const dailyTotal = db.prepare(`
    SELECT COALESCE(SUM(amount), 0) as total FROM tokens 
    WHERE sender_id = ? AND created_at >= ?
  `).get(userId, todayStart.toISOString());

  const projectedTotal = dailyTotal.total + newAmount;

  if (projectedTotal > RULES.DAILY_LIMIT) {
    return {
      flagged: true,
      type: 'DAILY_LIMIT',
      description: `Daily spending would reach ₹${projectedTotal.toLocaleString('en-IN')} (limit: ₹${RULES.DAILY_LIMIT.toLocaleString('en-IN')})`,
      score: 25,
      severity: 'Medium'
    };
  }

  return { flagged: false };
}

/**
 * Check 5: Duplicate pattern — same amount to same receiver
 */
function checkDuplicate(userId, amount, receiverId) {
  if (!receiverId) return { flagged: false };

  const windowStart = new Date(Date.now() - 5 * 60 * 1000).toISOString(); // 5 min

  const duplicates = db.prepare(`
    SELECT COUNT(*) as count FROM tokens 
    WHERE sender_id = ? AND receiver_id = ? AND amount = ? AND created_at >= ?
  `).get(userId, receiverId, amount, windowStart);

  if (duplicates.count >= 3) {
    return {
      flagged: true,
      type: 'DUPLICATE_PATTERN',
      description: `${duplicates.count} identical tokens (₹${amount}) to same receiver in 5 minutes`,
      score: 35,
      severity: 'High'
    };
  }

  return { flagged: false };
}

/**
 * Store fraud alert in database
 */
function storeAlert(userId, tokenId, assessment) {
  try {
    const insertAlert = db.prepare(`
      INSERT INTO fraud_alerts (alert_id, user_id, token_id, alert_type, description, severity)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    for (const detail of assessment.details) {
      insertAlert.run(
        uuidv4(),
        userId,
        tokenId || null,
        detail.type,
        detail.description,
        detail.severity || assessment.severity
      );
    }
  } catch (error) {
    console.error('Failed to store fraud alert:', error.message);
  }
}

/**
 * Get fraud statistics for dashboard
 */
function getFraudStats() {
  const totalAlerts = db.prepare('SELECT COUNT(*) as count FROM fraud_alerts').get();
  const unresolvedAlerts = db.prepare('SELECT COUNT(*) as count FROM fraud_alerts WHERE is_resolved = 0').get();
  const criticalAlerts = db.prepare("SELECT COUNT(*) as count FROM fraud_alerts WHERE severity = 'Critical' AND is_resolved = 0").get();
  const highAlerts = db.prepare("SELECT COUNT(*) as count FROM fraud_alerts WHERE severity = 'High' AND is_resolved = 0").get();

  const recentAlerts = db.prepare(`
    SELECT fa.*, u.name as user_name, u.email as user_email
    FROM fraud_alerts fa
    LEFT JOIN users u ON fa.user_id = u.user_id
    ORDER BY fa.created_at DESC
    LIMIT 20
  `).all();

  const alertsByType = db.prepare(`
    SELECT alert_type, COUNT(*) as count, severity
    FROM fraud_alerts
    GROUP BY alert_type
    ORDER BY count DESC
  `).all();

  return {
    total: totalAlerts.count,
    unresolved: unresolvedAlerts.count,
    critical: criticalAlerts.count,
    high: highAlerts.count,
    recent: recentAlerts,
    byType: alertsByType
  };
}

module.exports = {
  analyzeToken,
  getFraudStats,
  RULES
};
