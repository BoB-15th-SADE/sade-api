-- Extend saved provider configuration only. Existing assessments and context remain intact.
ALTER TABLE ops.ai_provider DROP CONSTRAINT ai_provider_provider_check;
ALTER TABLE ops.ai_provider ADD CONSTRAINT ai_provider_provider_check
    CHECK (provider IN ('gemini','openai','bedrock','openai_compatible'));
ALTER TABLE ops.ai_provider ADD COLUMN base_url text NOT NULL DEFAULT '';
ALTER TABLE ops.ai_provider ADD COLUMN auth_method text NOT NULL DEFAULT 'aws_keys'
    CHECK (auth_method IN ('aws_keys','api_key'));
