export type InvoiceState = 'DRAFT' | 'PAID' | 'VOID';

/** Invoice as returned by the API. */
export interface InvoiceDto {
  id: number;
  /** Human readable invoice number */
  number: string;
  amount: number;
  status: InvoiceState;
  note?: string | null;
  createdAt: Date;
}

export interface ListQuery {
  page?: string;
  status?: InvoiceState;
}
