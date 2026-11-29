import { Router, Request, Response } from 'express';

const ping = (req: Request, res: Response) => res.json({ pong: true });
const echo = (req: Request, res: Response) => res.status(202).json({ received: req.body.message as string });

const table = [
  { method: 'get', path: '/ping', handler: ping },
  { method: 'post', path: '/echo', handler: echo },
];

export class HealthRoutes {
  public router = Router();

  constructor() {
    this.router.get('/health', (req, res) => res.send('OK'));
    table.forEach(r => {
      (this.router as any)[r.method](r.path, r.handler);
    });
    for (const r of loadPlugins()) {
      this.router.get(r.path, r.handler);
    }
  }
}

declare function loadPlugins(): { path: string; handler: any }[];
