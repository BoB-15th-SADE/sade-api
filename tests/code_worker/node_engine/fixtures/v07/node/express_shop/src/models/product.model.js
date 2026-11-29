const { Schema, model } = require('mongoose');

const productSchema = new Schema({
  title: { type: String, required: true, maxlength: 120 },
  price: { type: Number, required: true, min: 0 },
  category: { type: String, enum: ['book', 'music', 'game'] },
  tags: [String],
  owner: { type: Schema.Types.ObjectId, ref: 'User' },
});

module.exports = model('Product', productSchema);
