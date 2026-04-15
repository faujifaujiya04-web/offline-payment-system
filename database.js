const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const DB_PATH = path.join(__dirname, 'data', 'payment.db');

// Ensure data directory exists
const fs = require('fs');
if (!fs.existsSync(path.join(__dirname, 'data'))) {
  fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
}

const db = new Database(DB_PATH);

// Enable WAL mode for better performance
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

function initializeDatabase() {
  // Users table
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      name TEXT NOT NULL,
      wallet_balance REAL DEFAULT 5000.00,
      role TEXT DEFAULT 'user' CHECK(role IN ('user', 'admin')),
      public_key TEXT,
      is_active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Tokens table
  db.exec(`
    CREATE TABLE IF NOT EXISTS tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token_id TEXT UNIQUE NOT NULL,
      sender_id TEXT NOT NULL,
      receiver_id TEXT,
      amount REAL NOT NULL,
      encrypted_payload TEXT NOT NULL,
      signature TEXT NOT NULL,
      status TEXT DEFAULT 'Issued' CHECK(status IN ('Issued', 'Sent', 'Unredeemed', 'Redeemed', 'Expired', 'Failed', 'Flagged')),
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      sent_at DATETIME,
      redeemed_at DATETIME,
      redemption_id TEXT,
      expires_at DATETIME,
      geo_lat REAL,
      geo_lng REAL,
      fraud_score REAL DEFAULT 0,
      fraud_flags TEXT DEFAULT '[]',
      FOREIGN KEY (sender_id) REFERENCES users(user_id)
    )
  `);

  // Redemption logs
  db.exec(`
    CREATE TABLE IF NOT EXISTS redemptions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      redemption_id TEXT UNIQUE NOT NULL,
      token_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      receiver_id TEXT NOT NULL,
      amount REAL NOT NULL,
      status TEXT DEFAULT 'Success' CHECK(status IN ('Success', 'Failed')),
      error_reason TEXT,
      redeemed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      verified_signature INTEGER DEFAULT 0,
      FOREIGN KEY (token_id) REFERENCES tokens(token_id)
    )
  `);

  // Fraud alerts
  db.exec(`
    CREATE TABLE IF NOT EXISTS fraud_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id TEXT UNIQUE NOT NULL,
      user_id TEXT,
      token_id TEXT,
      alert_type TEXT NOT NULL,
      description TEXT NOT NULL,
      severity TEXT DEFAULT 'Low' CHECK(severity IN ('Low', 'Medium', 'High', 'Critical')),
      is_resolved INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      resolved_at DATETIME
    )
  `);

  // Transaction log (for audit trail)
  db.exec(`
    CREATE TABLE IF NOT EXISTS transaction_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      action TEXT NOT NULL,
      token_id TEXT,
      amount REAL,
      details TEXT,
      ip_address TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Create indexes for performance
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_tokens_sender ON tokens(sender_id);
    CREATE INDEX IF NOT EXISTS idx_tokens_receiver ON tokens(receiver_id);
    CREATE INDEX IF NOT EXISTS idx_tokens_status ON tokens(status);
    CREATE INDEX IF NOT EXISTS idx_tokens_created ON tokens(created_at);
    CREATE INDEX IF NOT EXISTS idx_redemptions_token ON redemptions(token_id);
    CREATE INDEX IF NOT EXISTS idx_fraud_alerts_user ON fraud_alerts(user_id);
    CREATE INDEX IF NOT EXISTS idx_transaction_log_user ON transaction_log(user_id);
  `);

  // Seed demo data
  seedDemoData();
}

function seedDemoData() {
  const existingUsers = db.prepare('SELECT COUNT(*) as count FROM users').get();
  
  if (existingUsers.count === 0) {
    console.log('🌱 Seeding demo data...');
    
    const insertUser = db.prepare(`
      INSERT INTO users (user_id, email, password_hash, name, wallet_balance, role)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    const salt = bcrypt.genSaltSync(12);

    // Demo users
    const users = [
      {
        user_id: uuidv4(),
        email: 'alice@demo.com',
        password: 'password123',
        name: 'Alice Sharma',
        balance: 10000.00,
        role: 'user'
      },
      {
        user_id: uuidv4(),
        email: 'bob@demo.com',
        password: 'password123',
        name: 'Bob Patel',
        balance: 5000.00,
        role: 'user'
      },
      {
        user_id: uuidv4(),
        email: 'charlie@demo.com',
        password: 'password123',
        name: 'Charlie Kumar',
        balance: 7500.00,
        role: 'user'
      },
      {
        user_id: uuidv4(),
        email: 'admin@securepay.com',
        password: 'admin123',
        name: 'System Admin',
        balance: 0,
        role: 'admin'
      }
    ];

    const insertMany = db.transaction((users) => {
      for (const user of users) {
        insertUser.run(
          user.user_id,
          user.email,
          bcrypt.hashSync(user.password, salt),
          user.name,
          user.balance,
          user.role
        );
      }
    });

    insertMany(users);
    console.log('✅ Demo users created: alice@demo.com, bob@demo.com, charlie@demo.com, admin@securepay.com');
  }
}

module.exports = { db, initializeDatabase };
