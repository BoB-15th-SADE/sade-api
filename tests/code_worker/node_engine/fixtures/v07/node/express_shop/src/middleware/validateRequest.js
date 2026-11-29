const Joi = require('joi');

const validateRequest = (schema) => (req, res, next) => {
  const { error } = Joi.compile(schema).validate({ body: req.body, query: req.query });
  if (error) return res.status(400).json({ message: error.message });
  next();
};

module.exports = validateRequest;
