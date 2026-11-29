import type { NextApiRequest, NextApiResponse } from 'next';
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!['GET', 'HEAD'].includes(req.method!)) return res.status(405).end();
  const { pid } = req.query;
  res.json({ pid, comments: [] });
}
