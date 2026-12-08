<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\OrderController;

Route::prefix('v1')->group(function () {
    Route::get('/orders/{id}', [OrderController::class, 'show'])->middleware('auth:sanctum');
    Route::post('/orders', [OrderController::class, 'store']);
});
