export default async function handler(req, res) {
  if (req.method === 'POST') {
    const { name } = req.body;
    return res.status(201).json({ name });
  }
  res.json([{ id: 1 }]);
}
