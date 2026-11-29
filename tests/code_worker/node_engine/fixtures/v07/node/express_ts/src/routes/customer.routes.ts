import { Router } from 'express';
import { Customer } from '../models/customer.model';

const router = Router();

/**
 * List customers ordered by name.
 */
router.get('/', async (req, res) => {
  const customers = await Customer.findAll({ order: [['name', 'ASC']] });
  res.json(customers);
});

router.get('/:customerId', async (req, res) => {
  const customer = await Customer.findByPk(req.params.customerId);
  if (!customer) return res.status(404).json({ error: 'not found' });
  return res.json(customer);
});

export default router;
