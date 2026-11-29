-- Older results did not record the service. Only the built-in sample has a known historic service.
UPDATE ops.red_check_run
SET selection = selection || '{"service": "orders-demo"}'::jsonb,
    result = result || '{"service": "orders-demo"}'::jsonb
WHERE selection @> '{"environment_id": "local-orders", "api_id": "get-order"}'::jsonb
  AND NOT selection ? 'service';
