const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true },
    password: { type: String, required: true, minlength: 8, select: false },
    name: String,
    role: { type: String, enum: ['user', 'admin'], default: 'user' },
    addresses: [{ street: String, city: String }],
  },
  { timestamps: true }
);

module.exports = mongoose.model('User', userSchema);
