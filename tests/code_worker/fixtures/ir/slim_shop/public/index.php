<?php
use Slim\Factory\AppFactory;
use Slim\Routing\RouteCollectorProxy;
use App\Action\ItemAction;
use App\Middleware\Auth;

$app = AppFactory::create();

$app->group('/api', function (RouteCollectorProxy $group) {
    $group->get('/items', [ItemAction::class, 'list']);
    $group->post('/items', ItemAction::class)->add(new Auth());
});

$app->get('/ping', fn ($request, $response) => $response);

$app->run();
