<?php

namespace App\Http\Controllers\Api\V1;

use App\Events\ApplicationStatusUpdated;
use App\Http\Controllers\Controller;
use App\Models\Application;
use App\Models\Job;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class ApplicationController extends Controller
{
    public function index(Request $request, Job $job): JsonResponse
    {
        $this->authorizeCompanyOwnsJob($request, $job);

        return response()->json($job->applications()->latest()->paginate(20));
    }

    public function store(Request $request, Job $job): JsonResponse
    {
        abort_unless($job->status === 'published', 404);

        $validated = $request->validate([
            'applicant_name' => ['required', 'string', 'max:255'],
            'applicant_email' => ['required', 'email', 'max:255'],
            'resume_url' => ['required', 'url', 'max:2048'],
            'cover_letter' => ['nullable', 'string', 'max:5000'],
        ]);

        $application = $job->applications()->create([
            ...$validated,
            'status' => 'pending',
        ]);

        return response()->json($application, 201);
    }

    public function update(Request $request, Application $application): JsonResponse
    {
        $this->authorizeCompanyOwnsJob($request, $application->job);

        $validated = $request->validate([
            'status' => ['required', 'in:pending,reviewed,accepted,rejected'],
        ]);

        $application->update($validated);
        $application->refresh()->load('job');

        event(new ApplicationStatusUpdated($application));
        $this->notifyNode($application);

        return response()->json($application);
    }

    private function authorizeCompanyOwnsJob(Request $request, Job $job): void
    {
        abort_unless($request->user()?->id === $job->company_id, 403, 'You do not own this job posting.');
    }

    private function notifyNode(Application $application): void
    {
        $secret = (string) config('services.devboard.node_webhook_secret');
        $url = (string) config('services.devboard.node_webhook_url');

        if ($secret === '' || $url === '') {
            return;
        }

        $payload = [
            'application_id' => $application->id,
            'applicant_email' => $application->applicant_email,
            'status' => $application->status,
            'job_title' => $application->job->title,
        ];
        $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $signature = hash_hmac('sha256', $body, $secret);

        try {
            Http::withHeaders([
                'Content-Type' => 'application/json',
                'X-DevBoard-Signature' => $signature,
            ])->timeout(5)->post($url, $payload)->throw();
        } catch (ConnectionException $e) {
            Log::warning('Node notification service unavailable.', ['error' => $e->getMessage()]);
        } catch (\Throwable $e) {
            Log::error('Node notification webhook failed.', ['error' => $e->getMessage()]);
        }
    }
}
