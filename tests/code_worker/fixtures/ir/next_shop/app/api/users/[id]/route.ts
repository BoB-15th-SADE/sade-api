export async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return Response.json({ id });
}

export async function PUT(request: Request) {
  const body = await request.json();
  await fetch(`${process.env.PROFILE_URL}/profiles`, { method: 'POST', body: JSON.stringify({ email: body.email }) });
  return Response.json({ ok: true });
}
