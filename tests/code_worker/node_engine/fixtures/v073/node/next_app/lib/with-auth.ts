export function withAuth(fn: (req: Request) => Promise<Response>) {
  return async (req: Request) => {
    if (!req.headers.get('authorization')) return new Response('no', { status: 401 });
    return fn(req);
  };
}
