<?php

return [
    'devboard' => [
        'public_api_key' => env('DEVBOARD_PUBLIC_API_KEY'),
        'service_token' => env('DEVBOARD_SERVICE_TOKEN'),
        'node_webhook_url' => env('NODE_WEBHOOK_URL', 'http://node-service:4000/webhooks/application-status'),
        'node_webhook_secret' => env('NODE_LARAVEL_WEBHOOK_SECRET'),
    ],
];
