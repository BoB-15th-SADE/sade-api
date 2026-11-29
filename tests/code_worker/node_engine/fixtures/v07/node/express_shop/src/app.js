const express = require('express');
const swaggerUi = require('swagger-ui-express');
const routes = require('./routes');
const errorHandler = require('./middleware/error');

const app = express();
app.use(express.json());
app.use('/static', express.static('public'));
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup({}));
app.use(process.env.API_PREFIX || '/api/v1', routes);
app.use(errorHandler);

module.exports = app;
