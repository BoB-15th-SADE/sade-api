const express = require('express');
const passport = require('passport');

const router = express.Router();

router.get('/:id', passport.authenticate('jwt', { session: false }), (req, res) => {
  res.json({ id: req.params.id });
});

router.post('/', (req, res) => {
  const { email, name } = req.body;
  console.log('signup', email);
  res.status(201).json({ id: 1, name });
});

module.exports = router;
