<?php
namespace App\Middleware;

class Auth
{
    public function __invoke($request, $handler)
    {
        if (!$request->getHeaderLine('Authorization')) {
            return new \Slim\Psr7\Response(401);
        }
        return $handler->handle($request);
    }
}
