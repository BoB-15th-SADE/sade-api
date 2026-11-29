import 'reflect-metadata';
import { createExpressServer } from 'routing-controllers';
import { UserController } from './UserController';
const app = createExpressServer({ routePrefix: '/api', controllers: [UserController] });
app.get('/plain', (req, res) => res.json({ plain: true }));
app.listen(3000);
