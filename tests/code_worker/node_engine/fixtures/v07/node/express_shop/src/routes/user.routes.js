const express = require('express');
const { body, param, query } = require('express-validator');
const auth = require('../middleware/auth');
const { requireRole } = require('../middleware/auth');
const validate = require('../middleware/validate');
const userController = require('../controllers/user.controller');

const router = express.Router();

const createRules = [
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 8, max: 64 }),
  body('name').optional().isString(),
  body('role').optional().isIn(['user', 'admin']),
];

router.post('/', createRules, validate, userController.createUser);
router.get('/', auth, query('page').optional().isInt({ min: 1 }), userController.listUsers);
router
  .route('/:id')
  .get(auth, param('id').isMongoId(), validate, userController.getUser)
  .delete(auth, requireRole('admin'), userController.deleteUser);

module.exports = router;
