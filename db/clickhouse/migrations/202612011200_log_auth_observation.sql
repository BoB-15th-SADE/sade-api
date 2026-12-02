-- Whether the request of an uploaded log line carried credentials (an Authorization, Proxy-Authorization or Cookie
-- header, or an authenticated user), never their value: "credential", "none", or '' when the log does not say.
ALTER TABLE sade.logs ADD COLUMN IF NOT EXISTS `sade.auth` LowCardinality(String) DEFAULT '';
