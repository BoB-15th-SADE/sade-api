-- Masked logs written by vector. Column names are the field names in docs/contracts/vector_output_schema.json.
CREATE TABLE IF NOT EXISTS sade.logs
(
    -- A row without a usable time keeps the storage time (the user chose to continue without @timestamp).
    `@timestamp`                 DateTime64(3, 'UTC') DEFAULT now64(3),
    `event.category`             LowCardinality(String) DEFAULT '',
    `service.name`               LowCardinality(String) DEFAULT '',
    `service.type`               LowCardinality(String) DEFAULT '',
    `network.direction`          LowCardinality(String) DEFAULT '',
    `trace.id`                   String DEFAULT '',
    `span.id`                    String DEFAULT '',
    `parent.id`                  String DEFAULT '',
    `http.request.id`            String DEFAULT '',
    `destination.address`        String DEFAULT '',
    `destination.port`           UInt16 DEFAULT 0,
    `http.request.method`        LowCardinality(String) DEFAULT '',
    `url.path`                   String DEFAULT '',
    `http.response.status_code`  UInt16 DEFAULT 0,
    `client.ip`                  String DEFAULT '',
    `network.forwarded_ip`       String DEFAULT '',
    `host.name`                  LowCardinality(String) DEFAULT '',
    `http.request.body.content`  String DEFAULT '',
    `http.response.body.content` String DEFAULT '',
    -- Not sent by vector. Storage time, used only to find the rows of one upload for the preview.
    `ingested_at`                DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(`@timestamp`)
ORDER BY (`service.name`, `@timestamp`)
TTL toDateTime(`@timestamp`) + INTERVAL 30 DAY;
