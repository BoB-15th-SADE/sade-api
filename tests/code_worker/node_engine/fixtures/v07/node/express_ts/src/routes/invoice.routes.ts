import { Router } from 'express';
import { InvoiceController } from '@/controllers/invoice.controller';
import { Routes } from '@/interfaces/routes.interface';
import { authMiddleware, checkRole } from '@/middlewares/auth.middleware';
import { validate } from '@/middlewares/validate';
import { createInvoiceSchema } from '@/schemas/invoice.schema';

export class InvoiceRoutes implements Routes {
  public path = '/invoices';
  public router = Router();
  public controller = new InvoiceController();

  constructor() {
    this.initializeRoutes();
  }

  private initializeRoutes() {
    this.router.get(`${this.path}`, this.controller.list);
    this.router.get(`${this.path}/:id(\\d+)`, this.controller.get);
    this.router.post(`${this.path}`, authMiddleware, validate(createInvoiceSchema), this.controller.create);
    this.router.patch(`${this.path}/:id`, authMiddleware, this.controller.update);
    this.router.delete(`${this.path}/:id`, authMiddleware, checkRole('admin'), this.controller.remove);
  }
}
