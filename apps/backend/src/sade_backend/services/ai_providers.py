"""Official SDK adapters. Provider errors never expose SDK messages or credentials."""
import ipaddress
import json
import os
import re
from urllib.parse import urlsplit
from typing import Type
from pydantic import BaseModel

FREE_MODEL = 'gemini-3.5-flash-lite'
DEFAULTS = {'gemini': FREE_MODEL, 'openai': 'gpt-4.1-mini', 'bedrock': 'amazon.nova-lite-v1:0',
            'openai_compatible': 'gpt-4.1-mini'}

class ProviderError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)

ERRORS = {
    'missing_credentials': '모델 연결 정보가 없습니다. 설정에서 키를 등록해 주세요.',
    'free_only': '무료 전용 모드입니다. Gemini 무료 모델이나 내부망에 있는 로컬 모델만 실행할 수 있습니다.',
    'quota_exceeded': '모델 사용 한도를 넘었습니다. 잠시 후 다시 실행해 주세요.',
    'authentication_failed': '모델 키나 접근 권한을 확인해 주세요.',
    'provider_unavailable': '모델 서버에 연결하지 못했습니다. 잠시 후 연결을 확인해 주세요.',
    'invalid_request': '모델이 요청 형식이나 모델 ID를 지원하지 않습니다. 연결 설정을 확인해 주세요.',
    'provider_busy': '모델 서버에 요청이 몰렸습니다. 잠시 후 다시 실행해 주세요.',
    'invalid_output': '모델 응답의 형식이나 근거를 검증하지 못했습니다. 결과로 저장하지 않았습니다.',
    'interrupted': '서버가 다시 시작되어 점검이 중단됐습니다. 다시 실행해 주세요.',
}

def serving_schema(schema: Type[BaseModel]) -> dict:
    """Keep SDK generation constraints small; validate all bounds after generation."""
    def strip(value):
        if isinstance(value, dict):
            return {key: strip(child) for key, child in value.items()
                    if key not in {'minLength', 'maxLength', 'minItems', 'maxItems', 'title'}}
        if isinstance(value, list):
            return [strip(child) for child in value]
        return value
    return strip(schema.model_json_schema())


def free_only() -> bool:
    return os.getenv('SADE_AI_FREE_ONLY', '1') != '0'

# A server inside the customer network (Ollama, vLLM): a loopback or private address, the Docker host, or a bare or
# internal host name. A name heuristic, not a guarantee: it decides only what free-only mode lets run.
LOCAL_NAMES = {'localhost', 'host.docker.internal'}
LOCAL_SUFFIXES = ('.local', '.internal', '.lan', '.localhost')


def is_local_endpoint(base_url: str) -> bool:
    host = (urlsplit(base_url).hostname or '').lower() if base_url else ''
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback
    except ValueError:
        return host in LOCAL_NAMES or '.' not in host or host.endswith(LOCAL_SUFFIXES)


def enforce_cost(provider: str, model: str, base_url: str = '') -> None:
    allowed = (provider == 'gemini' and model == FREE_MODEL) or (provider == 'openai_compatible' and is_local_endpoint(base_url))
    if free_only() and not allowed:
        raise ProviderError('free_only')

def generate(provider: str, model: str, credential: dict, region: str, system: str,
             payload: dict, schema: Type[BaseModel], *, base_url: str = '',
             auth_method: str = 'aws_keys', max_output_tokens: int | None = None) -> tuple[BaseModel, dict]:
    enforce_cost(provider, model, base_url)
    if not credential and provider != 'openai_compatible':
        raise ProviderError('missing_credentials')
    prompt = json.dumps(payload, ensure_ascii=False)
    try:
        if provider == 'gemini':
            from google import genai
            from google.genai import types
            with genai.Client(api_key=credential['api_key'], http_options={'timeout': 90000,
                'retry_options': {'attempts': 3, 'initial_delay': 1, 'max_delay': 4,
                                  'http_status_codes': [500, 502, 503, 504]}}) as client:
                response = client.models.generate_content(model=model, contents=prompt,
                    config=types.GenerateContentConfig(system_instruction=system, temperature=0,
                        max_output_tokens=max_output_tokens or 16000, response_mime_type='application/json',
                        response_json_schema=serving_schema(schema)))
            value = schema.model_validate_json(response.text or '')
            usage = {'input_tokens': response.usage_metadata.prompt_token_count,
                     'output_tokens': response.usage_metadata.candidates_token_count}
        elif provider in ('openai', 'openai_compatible'):
            from openai import OpenAI
            if provider == 'openai_compatible' and not base_url:
                raise ProviderError('invalid_request')
            with OpenAI(api_key=credential.get('api_key') or 'not-needed', timeout=90, max_retries=0,
                        base_url=base_url if provider=='openai_compatible' else 'https://api.openai.com/v1') as client:
                response = client.chat.completions.create(model=model,
                    messages=[{'role':'system','content':system},{'role':'user','content':prompt+'\nJSON schema:\n'+json.dumps(schema.model_json_schema())}],
                    response_format={'type':'json_object'}, max_completion_tokens=max_output_tokens or 16000)
            value = schema.model_validate_json(response.choices[0].message.content or '')
            usage = {'input_tokens': response.usage.prompt_tokens, 'output_tokens': response.usage.completion_tokens}
        elif provider == 'bedrock':
            import boto3
            from botocore.config import Config
            if auth_method == 'api_key':
                from botocore.session import Session
                from botocore.tokens import ScopedEnvTokenProvider, TokenProviderChain
                # Scope the SDK's supported bearer-token provider to this client; never mutate process env.
                core = Session()
                core.register_component('token_provider', TokenProviderChain([
                    ScopedEnvTokenProvider(core, environ={'AWS_BEARER_TOKEN_BEDROCK':credential['api_key']})]))
                client = boto3.Session(botocore_session=core).client('bedrock-runtime', region_name=region,
                    aws_access_key_id='', aws_secret_access_key='',
                    config=Config(signature_version='bearer',connect_timeout=10,read_timeout=90,retries={'max_attempts':0}))
            elif auth_method == 'aws_keys':
                client = boto3.client('bedrock-runtime', region_name=region,
                    aws_access_key_id=credential['access_key_id'], aws_secret_access_key=credential['secret_access_key'],
                    aws_session_token=credential.get('session_token'),
                    config=Config(signature_version='v4',connect_timeout=10,read_timeout=90,retries={'max_attempts':0}))
            else:
                raise ProviderError('invalid_request')
            try:
                response = client.converse(modelId=model,system=[{'text':system}],
                    messages=[{'role':'user','content':[{'text':prompt+'\nJSON schema:\n'+json.dumps(schema.model_json_schema())}]}],
                    inferenceConfig={'maxTokens':max_output_tokens or 4096,'temperature':0})
            finally:
                client.close()
            value = schema.model_validate_json(''.join(p.get('text','') for p in response['output']['message']['content']))
            usage = {'input_tokens':response['usage']['inputTokens'],'output_tokens':response['usage']['outputTokens']}
        else:
            raise ProviderError('invalid_request')
        return value, usage
    except ProviderError:
        raise
    except Exception as exc:
        raise ProviderError(_error_code(exc)) from None


def _error_code(exc: Exception) -> str:
    from pydantic import ValidationError
    status = getattr(exc, 'status_code', None) or getattr(exc, 'code', None)
    if isinstance(exc, (ValidationError,json.JSONDecodeError)):
        code='invalid_output'
    elif status==429 or 'throttl' in type(exc).__name__.lower():
        code='quota_exceeded'
    elif status in (401,403):
        code='authentication_failed'
    elif status in (400,404):
        code='invalid_request'
    elif status in (500,502,503,504):
        code='provider_busy'
    else:
        code='provider_unavailable'
    return code


MAX_MODELS = 300
# Gemini reports generateContent for image and speech models too, and OpenAI lists carry no capability at all,
# so models that cannot chat are left out by name.
NOT_CHAT = re.compile(r'image|veo|tts|audio|embed|whisper|dall-e|moderation|transcribe|realtime|nano-banana|sora')


def list_models(provider: str, credential: dict, region: str = 'us-east-1', base_url: str = '',
                auth_method: str = 'aws_keys') -> list[str]:
    """Model IDs the credential can use for text generation, from the provider's own model list."""
    if not credential and provider != 'openai_compatible':
        raise ProviderError('missing_credentials')
    try:
        if provider == 'gemini':
            from google import genai
            with genai.Client(api_key=credential['api_key'], http_options={'timeout': 30000}) as client:
                ids = [m.name.removeprefix('models/') for m in client.models.list()
                       if m.name and 'generateContent' in (m.supported_actions or [])]
        elif provider in ('openai', 'openai_compatible'):
            from openai import OpenAI
            if provider == 'openai_compatible' and not base_url:
                raise ProviderError('invalid_request')
            with OpenAI(api_key=credential.get('api_key') or 'not-needed', timeout=30, max_retries=0,
                        base_url=base_url if provider == 'openai_compatible' else 'https://api.openai.com/v1') as client:
                ids = [m.id for m in client.models.list()]
        elif provider == 'bedrock':
            import boto3
            from botocore.config import Config
            if auth_method != 'aws_keys':
                raise ProviderError('invalid_request')  # listing needs the control-plane API: access keys only
            client = boto3.client('bedrock', region_name=region, aws_access_key_id=credential['access_key_id'],
                                  aws_secret_access_key=credential['secret_access_key'],
                                  aws_session_token=credential.get('session_token'),
                                  config=Config(connect_timeout=10, read_timeout=30, retries={'max_attempts': 0}))
            try:
                summaries = client.list_foundation_models(byOutputModality='TEXT')['modelSummaries']
            finally:
                client.close()
            ids = [x['modelId'] for x in summaries if 'ON_DEMAND' in (x.get('inferenceTypesSupported') or [])]
        else:
            raise ProviderError('invalid_request')
    except ProviderError:
        raise
    except Exception as exc:
        raise ProviderError(_error_code(exc)) from None
    return sorted(dict.fromkeys(x for x in ids if not NOT_CHAT.search(x.lower())))[:MAX_MODELS]
