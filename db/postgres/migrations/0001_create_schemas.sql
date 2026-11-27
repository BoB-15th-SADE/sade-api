CREATE SCHEMA IF NOT EXISTS staging;
CREATE SCHEMA IF NOT EXISTS result;
CREATE SCHEMA IF NOT EXISTS ops;

COMMENT ON SCHEMA staging IS 'Inputs written by workers before analysis';
COMMENT ON SCHEMA result IS 'Analysis results read by the backend';
COMMENT ON SCHEMA ops IS 'Jobs, runs and other operational state';
