<?php

return [
    'defaults' => [
        'guard' => env('AUTH_GUARD', 'web'),
        'passwords' => env('AUTH_PASSWORD_BROKER', 'companies'),
    ],
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'companies'],
    ],
    'providers' => [
        'companies' => ['driver' => 'eloquent', 'model' => App\Models\Company::class],
    ],
    'passwords' => [
        'companies' => [
            'provider' => 'companies',
            'table' => env('AUTH_PASSWORD_RESET_TOKEN_TABLE', 'password_reset_tokens'),
            'expire' => 60,
            'throttle' => 60,
        ],
    ],
    'password_timeout' => 10800,
];
