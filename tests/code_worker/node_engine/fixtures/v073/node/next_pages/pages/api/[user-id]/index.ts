export default function handler(req, res) { if (req.method === 'GET') res.json({ id: req.query['user-id'] }); }
