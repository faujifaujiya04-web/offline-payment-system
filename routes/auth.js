const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const { db } = require('../database');
const { requireAuth } = require('../middleware/auth');

// ─── Login Page ─────────────────────────────────
router.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('login', { title: 'Login', error: null });
});

// ─── Register Page ──────────────────────────────
router.get('/register', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('register', { title: 'Create Account', error: null });
});

// ─── Login API ──────────────────────────────────
router.post('/auth/login', (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      if (req.headers['content-type']?.includes('application/json')) {
        return res.status(400).json({ success: false, error: 'Email and password are required' });
      }
      return res.render('login', { title: 'Login', error: 'Email and password are required' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase().trim());

    if (!user || !bcrypt.compareSync(password, user.password_hash)) {
      if (req.headers['content-type']?.includes('application/json')) {
        return res.status(401).json({ success: false, error: 'Invalid credentials' });
      }
      return res.render('login', { title: 'Login', error: 'Invalid email or password' });
    }

    if (!user.is_active) {
      if (req.headers['content-type']?.includes('application/json')) {
        return res.status(403).json({ success: false, error: 'Account is disabled' });
      }
      return res.render('login', { title: 'Login', error: 'Your account has been disabled. Contact admin.' });
    }

    // Set session
    req.session.user = {
      user_id: user.user_id,
      email: user.email,
      name: user.name,
      role: user.role,
      wallet_balance: user.wallet_balance
    };

    // Log transaction
    db.prepare(`
      INSERT INTO transaction_log (user_id, action, details)
      VALUES (?, 'LOGIN', ?)
    `).run(user.user_id, `Login from ${req.ip}`);

    if (req.headers['content-type']?.includes('application/json')) {
      return res.json({ 
        success: true, 
        user: req.session.user,
        redirect: user.role === 'admin' ? '/admin' : '/dashboard'
      });
    }

    res.redirect(user.role === 'admin' ? '/admin' : '/dashboard');
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).render('login', { title: 'Login', error: 'Server error. Please try again.' });
  }
});

// ─── Register API ───────────────────────────────
router.post('/auth/register', (req, res) => {
  try {
    const { name, email, password, confirmPassword } = req.body;

    // Validation
    const errors = [];
    if (!name || name.trim().length < 2) errors.push('Name must be at least 2 characters');
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) errors.push('Valid email is required');
    if (!password || password.length < 6) errors.push('Password must be at least 6 characters');
    if (password !== confirmPassword) errors.push('Passwords do not match');

    if (errors.length > 0) {
      if (req.headers['content-type']?.includes('application/json')) {
        return res.status(400).json({ success: false, errors });
      }
      return res.render('register', { title: 'Create Account', error: errors.join('. ') });
    }

    // Check if email exists
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email.toLowerCase().trim());
    if (existing) {
      if (req.headers['content-type']?.includes('application/json')) {
        return res.status(409).json({ success: false, error: 'Email already registered' });
      }
      return res.render('register', { title: 'Create Account', error: 'This email is already registered' });
    }

    // Create user
    const userId = uuidv4();
    const passwordHash = bcrypt.hashSync(password, 12);

    db.prepare(`
      INSERT INTO users (user_id, email, password_hash, name, wallet_balance, role)
      VALUES (?, ?, ?, ?, 5000.00, 'user')
    `).run(userId, email.toLowerCase().trim(), passwordHash, name.trim());

    // Auto login
    req.session.user = {
      user_id: userId,
      email: email.toLowerCase().trim(),
      name: name.trim(),
      role: 'user',
      wallet_balance: 5000.00
    };

    // Log
    db.prepare(`
      INSERT INTO transaction_log (user_id, action, details)
      VALUES (?, 'REGISTER', 'New account created')
    `).run(userId);

    if (req.headers['content-type']?.includes('application/json')) {
      return res.json({ success: true, user: req.session.user, redirect: '/dashboard' });
    }

    res.redirect('/dashboard');
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).render('register', { title: 'Create Account', error: 'Server error. Please try again.' });
  }
});

// ─── Logout ─────────────────────────────────────
router.get('/logout', (req, res) => {
  if (req.session.user) {
    db.prepare(`
      INSERT INTO transaction_log (user_id, action, details)
      VALUES (?, 'LOGOUT', 'User logged out')
    `).run(req.session.user.user_id);
  }
  req.session.destroy();
  res.redirect('/login');
});

// ─── Get Current User (API) ─────────────────────
router.get('/api/auth/me', requireAuth, (req, res) => {
  const user = db.prepare('SELECT user_id, email, name, wallet_balance, role, created_at FROM users WHERE user_id = ?')
    .get(req.session.user.user_id);
  
  if (!user) {
    return res.status(404).json({ success: false, error: 'User not found' });
  }

  // Update session balance
  req.session.user.wallet_balance = user.wallet_balance;

  res.json({ success: true, user });
});

// ─── Get Wallet Balance (API) ───────────────────
router.get('/api/wallet/balance', requireAuth, (req, res) => {
  const user = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?')
    .get(req.session.user.user_id);
  
  req.session.user.wallet_balance = user.wallet_balance;
  res.json({ success: true, balance: user.wallet_balance });
});

// ─── Top Up Wallet (Demo) ──────────────────────
router.post('/api/wallet/topup', requireAuth, (req, res) => {
  const { amount } = req.body;
  const topupAmount = parseFloat(amount);

  if (!topupAmount || topupAmount <= 0 || topupAmount > 100000) {
    return res.status(400).json({ success: false, error: 'Invalid amount (₹1 - ₹1,00,000)' });
  }

  db.prepare('UPDATE users SET wallet_balance = wallet_balance + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?')
    .run(topupAmount, req.session.user.user_id);

  const user = db.prepare('SELECT wallet_balance FROM users WHERE user_id = ?')
    .get(req.session.user.user_id);

  req.session.user.wallet_balance = user.wallet_balance;

  db.prepare(`
    INSERT INTO transaction_log (user_id, action, amount, details)
    VALUES (?, 'TOPUP', ?, 'Wallet top-up')
  `).run(req.session.user.user_id, topupAmount);

  res.json({ success: true, newBalance: user.wallet_balance });
});

module.exports = router;
