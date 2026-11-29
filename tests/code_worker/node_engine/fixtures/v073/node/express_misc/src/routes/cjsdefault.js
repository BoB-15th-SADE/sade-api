const { Router } = require('express');
const router = Router();
router.get('/two', (req, res) => res.json({}));
exports.default = router;
