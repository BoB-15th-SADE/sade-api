import { auth } from '../../../lib/auth';
export const POST = auth(async function POST(req) { return Response.json({ w2: true }, { status: 201 }); });
