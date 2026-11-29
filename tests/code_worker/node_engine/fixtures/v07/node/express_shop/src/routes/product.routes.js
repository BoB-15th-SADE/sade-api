const { Router } = require('express');
const asyncHandler = require('express-async-handler');
const multer = require('multer');
const Joi = require('joi');
const auth = require('../middleware/auth');
const validateRequest = require('../middleware/validateRequest');
const productController = require('../controllers/product.controller');

const upload = multer({ dest: 'uploads/' });
const router = Router();

const createProduct = {
  body: Joi.object().keys({
    title: Joi.string().min(3).max(120).required(),
    price: Joi.number().min(0).required(),
    category: Joi.string().valid('book', 'music', 'game'),
    tags: Joi.array().items(Joi.string()),
  }),
};

const listProducts = {
  query: Joi.object({
    limit: Joi.number().integer().max(100),
    sort: Joi.string().valid('price', 'title'),
  }),
};

router.get('/', validateRequest(listProducts), asyncHandler(productController.list));
router.post('/', auth, validateRequest(createProduct), asyncHandler(productController.create));
router.get('/:productId(\\d+)', asyncHandler(productController.get));
router.post('/:productId/image', auth, upload.single('image'), productController.uploadImage);
router.get('/:productId/manual', productController.downloadManual);

module.exports = router;
