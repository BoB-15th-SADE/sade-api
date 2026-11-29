import { NextFunction, Request, Response } from 'express';
import { PrismaClient } from '@prisma/client';
import { HttpException } from '@exceptions/HttpException';
import { InvoiceService } from '@/services/invoice.service';
import { CreateInvoiceDto, updateInvoiceSchema } from '@/schemas/invoice.schema';
import { InvoiceDto, ListQuery } from '@/dtos/invoice.dto';

const prisma = new PrismaClient();

export class InvoiceController {
  private service = new InvoiceService();

  /**
   * List invoices. Supports paging.
   * @param req.query.page - page number
   */
  public list = async (req: Request<{}, {}, {}, ListQuery>, res: Response<InvoiceDto[]>, next: NextFunction) => {
    try {
      const page = Number(req.query.page ?? 1);
      const invoices = await this.service.findAll(page);
      res.status(200).json(invoices);
    } catch (error) {
      next(error);
    }
  };

  public get = async (req: Request<{ id: string }>, res: Response) => {
    const invoice = await prisma.invoice.findUnique({ where: { id: Number(req.params.id) }, include: { customer: true } });
    if (!invoice) throw new HttpException(404, 'Invoice not found');
    res.status(200).json({ data: invoice, message: 'findOne' });
  };

  public create = async (req: Request, res: Response) => {
    const data: CreateInvoiceDto = req.body;
    const created = await this.service.create(data);
    res.status(201).json(created);
  };

  public update = async (req: Request, res: Response) => {
    const body = updateInvoiceSchema.parse(req.body);
    const tenant = req.headers['x-tenant'];
    const updated = await prisma.invoice.update({ where: { id: Number(req.params.id) }, data: body });
    res.json({ data: updated, tenant });
  };

  public remove = async (req: Request, res: Response) => {
    await prisma.invoice.delete({ where: { id: Number(req.params.id) } });
    res.status(204).end();
  };
}
