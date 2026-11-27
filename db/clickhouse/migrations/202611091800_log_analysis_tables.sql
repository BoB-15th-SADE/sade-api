-- Helper tables of one log analysis run (apps/analysis-worker/.../log_analysis/run.py refresh, docs/contracts/README.md):
-- rebuilt from sade.logs at the start of every run, read by every log analysis query and by path_counts.
--   log_fronts:   a proxy row and the service behind it that logged the same span (Envoy/Istio shared spans).
--   log_ip_names: an upstream IP address and the service that logged the same request.
-- On an existing volume backend creates them at start (api/logs.py apply_columns), so the Mapper's path_counts can
-- run before the first log analysis.
CREATE TABLE IF NOT EXISTS sade.log_fronts (f_trace String, f_span String, f_front String, f_back String)
ENGINE = MergeTree ORDER BY tuple();
CREATE TABLE IF NOT EXISTS sade.log_ip_names (ip String, svc String)
ENGINE = MergeTree ORDER BY tuple();
