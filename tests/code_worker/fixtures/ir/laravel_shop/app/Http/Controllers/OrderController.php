<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class OrderController
{
    public function show($id)
    {
        return ['id' => $id];
    }

    public function store(Request $request)
    {
        $email = $request->input('email');
        Log::info('order for ' . $email);
        Http::post(env('NOTIFY_URL') . '/notify', ['email' => $email]);
        return ['ok' => true];
    }
}
