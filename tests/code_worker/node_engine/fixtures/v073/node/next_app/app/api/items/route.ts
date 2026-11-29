import { z } from 'zod';
const Item = z.object({ name: z.string().min(1), price: z.number().optional() });
export async function PUT(req: Request) {
  const json = await req.json();
  const parsed = Item.safeParse(json);
  if (!parsed.success) return Response.json({ issues: parsed.error.issues }, { status: 400 });
  return Response.json(parsed.data);
}
export async function POST(request: Request) {
  const { title, body } = await request.json();
  return Response.json({ title, body }, { status: 201 });
}
