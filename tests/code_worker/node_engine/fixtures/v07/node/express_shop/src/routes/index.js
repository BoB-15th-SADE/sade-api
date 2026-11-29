const router = require('express').Router();
const userRoutes = require('./user.routes');
const productRoutes = require('./product.routes');
const { apiLimiter } = require('../middleware/rateLimit');

router.use(apiLimiter);
router.use('/users', userRoutes);
router.use('/products', productRoutes);

/**
 * Health check. Returns service status.
 */
router.get('/health', (req, res) => res.json({ status: 'ok', uptime: process.uptime() }));

module.exports = router;
