import { withAuth } from '../../../lib/with-auth';
export const GET = withAuth(async (req) => Response.json({ w1: true }));
