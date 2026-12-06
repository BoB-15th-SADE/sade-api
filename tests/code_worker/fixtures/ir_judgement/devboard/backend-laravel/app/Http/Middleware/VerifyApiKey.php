<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Guards public read endpoints (e.g. GET /api/v1/jobs) behind a simple
 * API key, used to identify and rate-limit consumers such as the
 * WordPress plugin and the static frontend.
 */
class VerifyApiKey
{
    public function handle(Request $request, Closure $next): Response
    {
        $key = $request->header('X-API-Key');

        $expected = (string) config('services.devboard.public_api_key');

        if ($expected === '' || $key === '' || ! hash_equals($expected, $key)) {
            return response()->json([
                'message' => 'Invalid or missing API key.',
            ], 401);
        }

        return $next($request);
    }
}
