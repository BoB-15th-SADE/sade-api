<?php
namespace App\Action;

class ItemAction
{
    public function __invoke($request, $response, $args)
    {
        $body = $request->getParsedBody();
        error_log('item owner ' . $body['email']);
        return $response;
    }

    public function list($request, $response)
    {
        return $response;
    }
}
