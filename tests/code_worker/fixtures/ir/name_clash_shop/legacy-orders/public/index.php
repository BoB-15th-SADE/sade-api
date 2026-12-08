<?php
use Slim\Factory\AppFactory;

$app = AppFactory::create();

$app->get('/invoices/{id}', fn ($request, $response) => $response);

$app->run();
