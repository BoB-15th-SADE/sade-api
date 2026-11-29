import type { NextApiRequest, NextApiResponse } from 'next';
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { method } = req;
  switch (method) {
    case 'GET': {
      const { page = '1' } = req.query;
      return res.status(200).json([{ id: 1, title: 'a' }]);
    }
    case 'PUT':
    case 'POST': {
      const { title } = req.body;
      if (!title) return res.status(422).json({ error: 'title required' });
      return res.status(201).json({ id: 2, title });
    }
    default:
      res.setHeader('Allow', ['GET', 'POST', 'PUT']);
      return res.status(405).end(`Method ${method} Not Allowed`);
  }
}
