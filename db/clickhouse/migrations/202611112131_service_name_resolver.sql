-- Default behavior matches the analyzer's existing service.name -> host.name fallback.
-- The analysis worker replaces the function at the start of each run with the saved rules.
CREATE FUNCTION IF NOT EXISTS sade_resolved_service AS (service, host, ip, path, direction) -> if(service != '', service, host);
