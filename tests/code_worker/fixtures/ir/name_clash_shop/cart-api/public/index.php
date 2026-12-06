<?php
use Slim\Factory\AppFactory;

$app = AppFactory::create();

$app->get('/carts/{id}', fn ($request, $response) => $response);

$app->run();
