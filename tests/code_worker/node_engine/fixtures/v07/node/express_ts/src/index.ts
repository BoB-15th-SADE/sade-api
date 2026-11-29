import { App } from './app';
import { InvoiceRoutes } from '@/routes/invoice.routes';
import { HealthRoutes } from './routes/health.routes';
import customerRouter from './routes/customer.routes';

const app = new App([new InvoiceRoutes(), new HealthRoutes()], customerRouter);
app.listen();
