import express, { Router } from 'express';
import { Routes } from '@/interfaces/routes.interface';
import { errorMiddleware } from './middlewares/error.middleware';

export class App {
  public app: express.Application;
  public port: number;

  constructor(routes: Routes[], extra: Router) {
    this.app = express();
    this.port = Number(process.env.PORT) || 3000;
    this.app.use(express.json());
    this.initializeRoutes(routes);
    this.app.use('/api/customers', extra);
    this.app.use(errorMiddleware);
  }

  public listen() {
    this.app.listen(this.port);
  }

  private initializeRoutes(routes: Routes[]) {
    routes.forEach(route => {
      this.app.use('/api', route.router);
    });
  }
}
