<?php

use App\Http\Controllers\Api\V1\ApplicationController;
use App\Http\Controllers\Api\V1\AuthController;
use App\Http\Controllers\Api\V1\JobController;
use Illuminate\Support\Facades\Route;

/*
|--------------------------------------------------------------------------
| API Routes — v1
|--------------------------------------------------------------------------
| Public read endpoints require the "api.key" middleware (X-API-Key header).
| Write endpoints additionally require Sanctum authentication.
*/

Route::prefix('v1')->group(function () {

    Route::post('/auth/login', [AuthController::class, 'login']);

    Route::middleware('api.key')->group(function () {
        Route::get('/jobs', [JobController::class, 'index']);
        Route::get('/jobs/{job}', [JobController::class, 'show']);
    });

    Route::middleware('auth:sanctum')->group(function () {
        Route::post('/jobs', [JobController::class, 'store']);
        Route::post('/jobs/{job}/applications', [ApplicationController::class, 'store']);
        Route::get('/jobs/{job}/applications', [ApplicationController::class, 'index']);
        Route::patch('/applications/{application}', [ApplicationController::class, 'update']);
    });
});
