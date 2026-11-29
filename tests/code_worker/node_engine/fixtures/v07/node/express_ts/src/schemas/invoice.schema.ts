import { z } from 'zod';

export const createInvoiceSchema = z.object({
  body: z.object({
    number: z.string().min(3).max(20),
    amount: z.number().positive(),
    status: z.enum(['DRAFT', 'PAID', 'VOID']).optional(),
    customerId: z.number().int(),
  }),
});

export const updateInvoiceSchema = z.object({
  amount: z.number().positive().optional(),
  note: z.string().max(500).nullable().optional(),
});

export type CreateInvoiceDto = z.infer<typeof createInvoiceSchema>['body'];
