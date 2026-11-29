export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get('file') as File;
  const note = form.get('note');
  return Response.json({ size: file.size, note }, { status: 201 });
}
