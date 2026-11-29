import { PrismaClient } from '@prisma/client';
import { CreateInvoiceDto } from '@/schemas/invoice.schema';
import { InvoiceDto } from '@/dtos/invoice.dto';

export class InvoiceService {
  private prisma = new PrismaClient();

  public async findAll(page: number): Promise<InvoiceDto[]> {
    return this.prisma.invoice.findMany({ skip: (page - 1) * 20, take: 20 }) as any;
  }

  public async create(data: CreateInvoiceDto) {
    return this.prisma.invoice.create({ data });
  }
}
