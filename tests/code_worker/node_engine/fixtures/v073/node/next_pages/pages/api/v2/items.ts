import { createRouter } from 'next-connect';
const router = createRouter();
router.get((req, res) => { res.json([{ id: 1 }]); });
router.post(async (req, res) => { res.status(201).json({ created: req.body.name }); });
export default router.handler();
