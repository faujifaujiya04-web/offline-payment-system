/**
 * Authentication middleware
 * Protects routes that require user to be logged in
 */

function requireAuth(req, res, next) {
  if (req.session && req.session.user) {
    return next();
  }
  
  // Check if it's an API request
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ 
      success: false, 
      error: 'Authentication required. Please log in.' 
    });
  }
  
  // Redirect to login for page requests
  res.redirect('/login');
}

/**
 * Admin middleware
 * Ensures the user has admin role
 */
function requireAdmin(req, res, next) {
  if (req.session && req.session.user && req.session.user.role === 'admin') {
    return next();
  }
  
  if (req.path.startsWith('/api/') || req.path.startsWith('/admin/api/')) {
    return res.status(403).json({ 
      success: false, 
      error: 'Admin access required.' 
    });
  }
  
  res.redirect('/login');
}

/**
 * Optional auth — sets user on req if logged in, but doesn't block
 */
function optionalAuth(req, res, next) {
  if (req.session && req.session.user) {
    req.user = req.session.user;
  }
  next();
}

module.exports = { requireAuth, requireAdmin, optionalAuth };
