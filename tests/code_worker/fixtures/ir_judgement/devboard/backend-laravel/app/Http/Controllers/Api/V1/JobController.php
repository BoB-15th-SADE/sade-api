<?php

namespace App\Http\Controllers\Api\V1;

use App\Events\JobCreated;
use App\Http\Controllers\Controller;
use App\Http\Requests\StoreJobRequest;
use App\Http\Resources\JobResource;
use App\Models\Job;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Public + authenticated endpoints for job postings.
 *
 * GET  /api/v1/jobs           public (requires X-API-Key)
 * GET  /api/v1/jobs/{job}     public (requires X-API-Key)
 * POST /api/v1/jobs           authenticated (Sanctum, company token)
 */
class JobController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $query = Job::query()->published()->with('company');

        if ($request->filled('remote')) {
            $query->where('is_remote', filter_var($request->input('remote'), FILTER_VALIDATE_BOOLEAN));
        }

        if ($request->filled('search')) {
            $query->where('title', 'like', '%' . $request->string('search') . '%');
        }

        $perPage = min((int) $request->input('limit', 15), 50);

        $jobs = $query->latest('published_at')->paginate($perPage);

        return JobResource::collection($jobs)
            ->response()
            ->setStatusCode(200);
    }

    public function show(Job $job): JsonResponse
    {
        abort_unless($job->status === 'published', 404);

        return (new JobResource($job->load('company')))
            ->response()
            ->setStatusCode(200);
    }

    public function store(StoreJobRequest $request): JsonResponse
    {
        $job = $request->user()->jobs()->create([
            ...$request->validated(),
            'status' => 'published',
            'published_at' => now(),
        ]);

        event(new JobCreated($job));

        return (new JobResource($job))
            ->response()
            ->setStatusCode(201);
    }
}
