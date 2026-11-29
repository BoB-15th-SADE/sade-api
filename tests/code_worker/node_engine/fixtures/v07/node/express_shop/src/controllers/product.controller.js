const Product = require('../models/product.model');
const ApiError = require('../utils/ApiError');

async function list(req, res) {
  const { limit = 20, sort } = req.query;
  const products = await Product.find().sort(sort).limit(Number(limit));
  res.status(200).json({ results: products, count: products.length });
}

async function create(req, res) {
  const product = await Product.create(req.body);
  res.status(201).send(product);
}

async function get(req, res) {
  const product = await Product.findById(req.params.productId);
  if (!product) {
    throw new ApiError(404, 'Product not found');
  }
  res.json(product);
}

function uploadImage(req, res) {
  const tenant = req.get('X-Tenant-Id');
  res.status(201).json({ filename: req.file.filename, tenant });
}

function downloadManual(req, res) {
  res.download(`manuals/${req.params.productId}.pdf`);
}

module.exports = { list, create, get, uploadImage, downloadManual };
