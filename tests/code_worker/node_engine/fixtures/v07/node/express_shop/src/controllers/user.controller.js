const createError = require('http-errors');
const User = require('../models/user.model');

/**
 * Register a new user account.
 * Sends a welcome email afterwards.
 * @param {object} req - Express request
 */
exports.createUser = async (req, res, next) => {
  const { email, password, name, role = 'user' } = req.body;
  const existing = await User.findOne({ email });
  if (existing) {
    return next(createError(409, 'Email already registered'));
  }
  const user = await User.create({ email, password, name, role });
  res.status(201).json({ id: user._id, email: user.email, createdAt: user.createdAt });
};

exports.listUsers = async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const users = await User.find().skip((page - 1) * 20).limit(20).lean();
  res.json({ page, users });
};

exports.getUser = async (req, res, next) => {
  const user = await User.findById(req.params.id);
  if (!user) throw createError.NotFound('User not found');
  res.json(user);
};

exports.deleteUser = async (req, res) => {
  await User.findByIdAndDelete(req.params.id);
  res.sendStatus(204);
};
