"""AI settings and chat shapes. No executable tools or raw traffic are sent."""
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, field_validator, model_validator

Provider = Literal['gemini', 'openai', 'bedrock', 'openai_compatible']

class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')

class ContextInput(StrictModel):
    base_version: int = Field(ge=1)
    business_context: str = Field(max_length=5000)
    infrastructure_md: str = Field(max_length=24000)
    infrastructure_filename: str = Field(default='', max_length=200)
    active_provider: Provider = 'gemini'

class ProviderInput(StrictModel):
    model: str = Field(min_length=1, max_length=200, pattern=r'^[A-Za-z0-9._:/-]+$')
    api_key: SecretStr | None = None
    access_key_id: SecretStr | None = None
    secret_access_key: SecretStr | None = None
    session_token: SecretStr | None = None
    region: str = Field(default='us-east-1', pattern=r'^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]$')
    base_url: str = Field(default='', max_length=2000)
    auth_method: Literal['aws_keys', 'api_key'] = 'aws_keys'
    # Other models of the same provider and credential the chat may use. `model` is the default and the tested one.
    extra_models: list[Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r'^[A-Za-z0-9._:/-]+$')]] = Field(
        default_factory=list, max_length=8)

    @field_validator('base_url')
    @classmethod
    def valid_base_url(cls, value):
        if not value:
            return value
        try:
            parsed = urlsplit(value)
            port = parsed.port
            if (parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.query or parsed.fragment
                    or '\\' in value or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)
                    or port == 0):
                raise ValueError
        except ValueError:
            raise ValueError('Base URL must be an HTTP(S) URL without credentials, query or fragment') from None
        return value.rstrip('/')

class ModelsInput(StrictModel):
    """Credentials to list models with before saving them; empty fields use the saved connection."""
    api_key: SecretStr | None = None
    access_key_id: SecretStr | None = None
    secret_access_key: SecretStr | None = None
    session_token: SecretStr | None = None
    region: str | None = Field(default=None, pattern=r'^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]$')
    base_url: str | None = Field(default=None, max_length=2000)
    auth_method: Literal['aws_keys', 'api_key'] | None = None

    @field_validator('base_url')
    @classmethod
    def valid_base_url(cls, value):
        return ProviderInput.valid_base_url(value) if value else value

class ModelOption(BaseModel):
    id: str
    # False while free-only mode is on and this model is not one it lets run.
    allowed: bool

class ProviderModels(BaseModel):
    models: list[ModelOption]
    free_only: bool

class AssessmentChatInput(StrictModel):
    run_id: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    language: Literal["ko", "en"] = "ko"
    api_refs: list[Annotated[str, StringConstraints(min_length=1, max_length=4000)]] = Field(default_factory=list, max_length=4)
    # Continue a saved conversation; without it a new one is saved.
    chat_id: str | None = Field(default=None, pattern=r'^chat-[0-9a-f]{32}$')
    # The conversation this browser last used when it opened a different analysis.
    memory_chat_id: str | None = Field(default=None, pattern=r'^chat-[0-9a-f]{32}$')
    # The framework check the question started from, in guide numbers ("3.4.1-1").
    check_id: str | None = Field(default=None, pattern=r'^3\.\d\.\d{1,2}-\d{1,2}$')
    # A connected model to answer with; without it the model chosen in AI settings.
    provider: Provider | None = None
    # One of that provider's models; without it the provider's default model.
    model: str | None = Field(default=None, max_length=200)
    # The dashboard page open beside the chat, by its route ("/ai-configuration"). Unknown routes are ignored.
    page: str | None = Field(default=None, max_length=60, pattern=r'^/[a-z0-9/-]*$')
    # Recompute visible results for the selected run. Never accept counts or rows from the client.
    inventory_filters: dict[str, Annotated[str, StringConstraints(min_length=1, max_length=512)]] = Field(
        default_factory=dict, max_length=21)
    inventory_filters_incomplete: bool = False

    @field_validator('inventory_filters')
    @classmethod
    def valid_filters(cls, values):
        choices = {
            "state": {"shadow", "zombie", "none"},
            "kind": {"api", "gateway_probe", "external_target", "observation"},
            "source": {"code", "spec", "log", "unknown"},
            "access_scope": {"public", "partner", "internal", "unknown"},
            "status": {"documented", "not_in_spec", "shadow", "unknown"},
            "usage": {"ok", "not_called", "no_logs_for_service", "undetermined", "route_not_found",
                      "gateway_not_called", "gateway_scope_incomplete"},
            "sensitive": {"true", "false"}, "gateway_bypass": {"true"},
        }
        keys = set(choices) | {"priority_grade", "priority_status", "service", "external", "exposure",
                               "analysis_status", "auth", "method", "label", "q", "scan_id",
                               "added_since_run_id", "added_since_scan_id"}
        for key, value in values.items():
            if key not in keys or "\x00" in value or not value.strip():
                raise ValueError("Invalid inventory filter")
            if key == "sensitive" and value not in choices[key]:
                raise ValueError("Invalid sensitivity")
            if key in choices and not set(value.split(",")) <= choices[key]:
                raise ValueError("Invalid inventory filter value")
        return values


class AssessmentChatAnswer(StrictModel):
    answer: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=3000)]


class AssessmentChatLink(StrictModel):
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    api_ref: str


class AssessmentChatReply(AssessmentChatAnswer):
    chat_id: str
    provider: Provider
    model: str
    api_links: list[AssessmentChatLink]


class ChatTurn(StrictModel):
    question: str
    answer: str
    provider: Provider
    model: str
    api_links: list[AssessmentChatLink]
    created_at: datetime


class ChatSummary(StrictModel):
    id: str
    run_id: str
    check_id: str | None
    title: str
    turns: int
    updated_at: datetime


class ChatList(StrictModel):
    items: list[ChatSummary]


class ChatDetail(ChatSummary):
    items: list[ChatTurn]
