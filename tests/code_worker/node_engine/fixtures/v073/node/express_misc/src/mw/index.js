const jwt = require('jsonwebtoken');
function verifyToken(req, res, next) {
  const header = req.headers['authorization'] || '';
  try { req.user = jwt.verify(header.replace('Bearer ', ''), 'k'); next(); } catch (e) { return res.status(401).json({ error: 'invalid token' }); }
}
const requireRole = (role) => (req, res, next) => {
  if (!req.user || req.user.role !== role) return res.status(403).json({ error: 'forbidden' });
  next();
};
function isLoggedIn(req, res, next) {
  if (req.session && req.session.userId) return next();
  res.status(401).json({ error: 'login required' });
}
module.exports = { verifyToken, requireRole, isLoggedIn };
