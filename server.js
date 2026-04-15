require("dotenv").config();
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const path = require("path");
const { initializeDatabase } = require("./database");

const app = express();
const PORT = process.env.PORT || 3000;

// Initialize database
initializeDatabase();

// Security middleware
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          "'unsafe-eval'",
          "https://cdnjs.cloudflare.com",
          "https://unpkg.com",
          "https://cdn.jsdelivr.net",
        ],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: [
          "'self'",
          "'unsafe-inline'",
          "https://fonts.googleapis.com",
          "https://cdnjs.cloudflare.com",
          "https://cdn.jsdelivr.net",
        ],
        fontSrc: [
          "'self'",
          "https://fonts.gstatic.com",
          "https://cdnjs.cloudflare.com",
        ],
        imgSrc: ["'self'", "data:", "blob:"],
        connectSrc: ["'self'"],
        mediaSrc: ["'self'"],
        workerSrc: ["'self'"],
      },
    },
  }),
);

app.use(cors());
app.use(express.json({ limit: "5mb" }));
app.use(express.urlencoded({ extended: true }));

// Session configuration
app.use(
  session({
    secret: process.env.SESSION_SECRET || "fallback_secret_key",
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: false, // Set to true in production with HTTPS
      httpOnly: true,
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    },
  }),
);

// Rate limiting
const limiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minute
  max: 100,
  message: { error: "Too many requests. Please try again later." },
});
app.use("/api/", limiter);

// View engine
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

// Static files
app.use(express.static(path.join(__dirname, "public")));

// Make session user available to all templates
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  res.locals.currentPath = req.path;
  next();
});

// Routes
const authRoutes = require("./routes/auth");
const tokenRoutes = require("./routes/tokens");
const adminRoutes = require("./routes/admin");

app.use("/", authRoutes);
app.use("/", tokenRoutes);
app.use("/admin", adminRoutes);

// PWA manifest
app.get("/manifest.json", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "manifest.json"));
});

// Service worker
app.get("/sw.js", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "sw.js"));
});

// Home redirect
app.get("/", (req, res) => {
  if (req.session.user) {
    if (req.session.user.role === "admin") {
      return res.redirect("/admin");
    }
    return res.redirect("/dashboard");
  }
  res.redirect("/login");
});

// 404 handler
app.use((req, res) => {
  res.status(404).render("error", {
    title: "404 - Not Found",
    message: "The page you are looking for does not exist.",
    code: 404,
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error("❌ Error:", err.stack);
  res.status(500).render("error", {
    title: "500 - Server Error",
    message: "Something went wrong. Please try again.",
    code: 500,
  });
});

// Start server — bind to 0.0.0.0 for LAN access (mobile testing)
const HOST = "0.0.0.0";
app.listen(PORT, HOST, () => {
  // Detect LAN IP
  const os = require("os");
  const nets = os.networkInterfaces();
  let lanIP = "localhost";
  for (const iface of Object.values(nets)) {
    for (const cfg of iface) {
      if (cfg.family === "IPv4" && !cfg.internal) {
        lanIP = cfg.address;
        break;
      }
    }
    if (lanIP !== "localhost") break;
  }

  console.log("");
  console.log("╔══════════════════════════════════════════════════╗");
  console.log("║   🔐 Offline Token Payment System               ║");
  console.log("║   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━    ║");
  console.log(`║   🌐 Local:   http://localhost:${PORT}           ║`);
  console.log(`║   📱 Mobile:  http://${lanIP}:${PORT}            ║`);
  console.log("║                                                  ║");
  console.log("║   Demo Accounts:                                 ║");
  console.log("║   👤 alice@demo.com / password123 (₹10,000)     ║");
  console.log("║   👤 bob@demo.com   / password123 (₹5,000)      ║");
  console.log("║   👑 admin@securepay.com / admin123              ║");
  console.log("╚══════════════════════════════════════════════════╝");
  console.log("");
});

module.exports = app;
