// The DAST screen for one API. Kept apart from DastPage so linking to it does not load the screen.
export function dastHref(runId: string, apiRef: string) {
  return '/dast?' + new URLSearchParams({ run_id: runId, api: apiRef });
}
