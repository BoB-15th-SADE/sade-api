"""AI model configuration and the bounded evidence projection the chat sends.

GET never invokes a model. A model only receives an allowlisted evidence projection.
Management priorities, policies and source data are never changed by AI.
"""
import json
import os
import re
from pathlib import Path

from sade_common.secrets import decrypt, encrypt
from sade_backend import db
from sade_backend.models import PRIORITY_V5
from sade_backend.problems import ProblemException
from sade_backend.services import results
from sade_backend.services import ai_models as m, ai_providers as providers

FRAMEWORK = json.loads((Path(__file__).parent.parent / 'data' / 'framework.json').read_text(encoding='utf-8'))

def redact_secrets(text: str) -> str:
    text = re.sub(r'-----BEGIN [^-]+-----.*?-----END [^-]+-----', '[비밀키 제거]', text, flags=re.S)
    text = re.sub(r'(?:AIza[\w-]{20,}|AQ\.[\w.-]{20,}|sk-[\w-]{15,}|AKIA[A-Z0-9]{16})', '[키 제거]', text)
    text = re.sub(r'(?i)\bBearer\s+[\w.\-/+=]+', 'Bearer [제거]', text)
    text = re.sub(r'\beyJ[\w-]+\.[\w-]+\.[\w-]+', '[토큰 제거]', text)
    text = re.sub(r'(?im)((?:password|passwd|api[_-]?key|secret(?:_access_key)?|access_token|authorization)\s*[:=]\s*)[^\s,;]+', r'\1[제거]', text)
    return text

def clean(text: str) -> str:
    return redact_secrets(text).replace('·', ',').replace('–', '-')

def clean_tree(value):
    if isinstance(value, str): return clean(value)
    if isinstance(value, list): return [clean_tree(x) for x in value]
    if isinstance(value, dict): return {k: clean_tree(v) for k,v in value.items()}
    return value

def context(conn) -> dict:
    return dict(conn.execute('SELECT * FROM ops.ai_context WHERE singleton').fetchone())

def credentials(row: dict) -> dict:
    if row.get('credential'):
        return json.loads(decrypt(bytes(row['credential'])))
    if row['provider'] == 'gemini' and os.getenv('SADE_AI_GEMINI_KEY'):
        return {'api_key': os.environ['SADE_AI_GEMINI_KEY']}
    return {}

def provider_row(conn, provider: str, *, lock=False) -> dict:
    row = conn.execute('SELECT * FROM ops.ai_provider WHERE provider=%s' + (' FOR UPDATE' if lock else ''), (provider,)).fetchone()
    return dict(row) | {'configured':True} if row else {
        'provider':provider,'model':providers.DEFAULTS[provider],'extra_models':[], 'region':'us-east-1','base_url':'','auth_method':'aws_keys',
        'state':'not_connected','checked_at':None,'error_code':None,'credential':None,'updated_at':None,'configured':False}

def public_provider(row: dict) -> dict:
    return {k:v for k,v in row.items() if k != 'credential'} | {
        'has_credentials': bool(credentials(row)),
        'credential_source': 'environment' if not row.get('credential') and credentials(row) else 'saved' if row.get('credential') else 'none',
        'sdk': {'gemini':'google-genai','openai':'openai','bedrock':'boto3','openai_compatible':'openai'}[row['provider']],
        'error_message': providers.ERRORS.get(row.get('error_code')),
        'local_endpoint': row['provider']=='openai_compatible' and providers.is_local_endpoint(row.get('base_url') or ''),
    }

def get_config(conn) -> dict:
    cfg = context(conn)
    return {'context':{k:v for k,v in cfg.items() if k != 'singleton'},
        'providers':[public_provider(provider_row(conn,p)) for p in providers.DEFAULTS],
        'framework':{k:v for k,v in FRAMEWORK.items() if k != 'controls'} | {
            'control_count':len(FRAMEWORK['controls']),
            'controls':[{k:c[k] for k in ('id','title','url')} for c in FRAMEWORK['controls']]},
        'free_only':providers.free_only()}

def update_context(conn, body: m.ContextInput) -> dict:
    row = conn.execute('UPDATE ops.ai_context SET version=version+1, business_context=%s, infrastructure_md=%s,'
        ' infrastructure_filename=%s, active_provider=%s, updated_at=now() WHERE singleton AND version=%s RETURNING version',
        (clean(body.business_context), clean(body.infrastructure_md), Path(body.infrastructure_filename).name,
         body.active_provider, body.base_version)).fetchone()
    if not row: raise ProblemException(409, '다른 화면에서 설정이 변경됐습니다. 새로고침한 뒤 저장해 주세요.')
    return get_config(conn)

def save_provider(conn, provider: str, body: m.ProviderInput) -> dict:
    if len(body.model) > 200: raise ProblemException(422, '모델 이름을 확인해 주세요.')
    if (provider == 'openai_compatible') != bool(body.base_url):
        raise ProblemException(422, '호환 Provider의 Base URL을 확인해 주세요.')
    saved = provider_row(conn,provider)
    new = {k:v.get_secret_value() for k,v in body if isinstance(v, m.SecretStr) and v.get_secret_value().strip()}
    secret = credentials(saved)
    # A local OpenAI-compatible server (Ollama, vLLM) often needs no key.
    required = (['access_key_id','secret_access_key'] if provider=='bedrock' and body.auth_method=='aws_keys'
                else [] if provider=='openai_compatible' else ['api_key'])
    allowed_keys = ['api_key'] if provider=='openai_compatible' else required
    allowed = set(allowed_keys) | ({'session_token'} if provider=='bedrock' and body.auth_method=='aws_keys' else set())
    if new.keys() - allowed:
        raise ProblemException(422, '선택한 인증 방식의 연결 정보만 입력해 주세요.')
    switching = provider=='bedrock' and body.auth_method != saved['auth_method']
    if new or switching:
        if not all(new.get(k) for k in required): raise ProblemException(422, '연결 정보를 모두 입력해 주세요.')
        secret = new
    encrypted = encrypt(json.dumps(secret)) if secret and (new or saved.get('credential')) else None
    extra = [x for x in dict.fromkeys(body.extra_models) if x != body.model]
    conn.execute('INSERT INTO ops.ai_provider(provider,model,extra_models,region,base_url,auth_method,credential) VALUES(%s,%s,%s,%s,%s,%s,%s) '
        "ON CONFLICT(provider) DO UPDATE SET model=EXCLUDED.model,extra_models=EXCLUDED.extra_models,region=EXCLUDED.region,"
        "credential=EXCLUDED.credential,base_url=EXCLUDED.base_url,auth_method=EXCLUDED.auth_method,"
        "state='not_connected',checked_at=NULL,error_code=NULL,updated_at=now()",
        (provider,body.model,extra,body.region,body.base_url,body.auth_method,encrypted))
    return public_provider(provider_row(conn,provider))

def delete_provider(conn, provider: str) -> dict:
    conn.execute('DELETE FROM ops.ai_provider WHERE provider=%s', (provider,))
    return public_provider(provider_row(conn,provider))

class Ping(m.StrictModel):
    ok: bool

def list_provider_models(conn, provider: str, body: m.ModelsInput) -> dict:
    """The provider's own model list for the typed credential, or the saved one when nothing is typed."""
    saved = provider_row(conn, provider)
    typed = {k: v.get_secret_value() for k, v in body if isinstance(v, m.SecretStr) and v.get_secret_value().strip()}
    region = body.region or saved['region']
    base_url = body.base_url if body.base_url is not None else saved['base_url']
    auth_method = body.auth_method or saved['auth_method']
    aws_keys = provider == 'bedrock' and auth_method == 'aws_keys'
    allowed = {'access_key_id', 'secret_access_key', 'session_token'} if aws_keys else {'api_key'}
    if typed.keys() - allowed:
        raise ProblemException(422, '선택한 인증 방식의 연결 정보만 입력해 주세요.')
    # The saved key goes only to the address it was saved for.
    secret = typed or (credentials(saved) if base_url == saved['base_url'] else {})
    if aws_keys and typed and not all(typed.get(k) for k in ('access_key_id', 'secret_access_key')):
        raise ProblemException(422, '연결 정보를 모두 입력해 주세요.')
    if not secret and provider != 'openai_compatible':
        raise ProblemException(409, providers.ERRORS['missing_credentials'])
    try:
        ids = providers.list_models(provider, secret, region, base_url, auth_method)
    except providers.ProviderError as exc:
        status = {'quota_exceeded': 429, 'authentication_failed': 400, 'missing_credentials': 409,
                  'invalid_request': 422}.get(exc.code, 503)
        raise ProblemException(status, providers.ERRORS[exc.code]) from None
    free = providers.free_only()
    def allowed(model: str) -> bool:
        try:
            providers.enforce_cost(provider, model, base_url)
            return True
        except providers.ProviderError:
            return False
    return {'models': [{'id': x, 'allowed': allowed(x)} for x in ids], 'free_only': free}

def test_provider(provider: str) -> dict:
    with db.connection() as conn: row=provider_row(conn,provider)
    secret=credentials(row)
    error=None
    try:
        value,_=providers.generate(provider,row['model'],secret,row['region'],
            'Reply with JSON {"ok":true}. No tools.', {'message':'Connection test'}, Ping,
            base_url=row['base_url'],auth_method=row['auth_method'])
        if value.ok is not True: raise providers.ProviderError('invalid_output')
    except providers.ProviderError as exc: error=exc.code
    with db.connection() as conn:
        # A concurrent edit must not inherit a test of another model/credential.
        current=provider_row(conn,provider,lock=True)
        if (any(current[k] != row[k] for k in ('model','region','base_url','auth_method','configured','updated_at'))
                or current.get('credential') != row.get('credential') or credentials(current) != secret):
            raise ProblemException(409,'연결 정보가 변경됐습니다. 다시 확인해 주세요.')
        changed=conn.execute('INSERT INTO ops.ai_provider(provider,model,region,base_url,auth_method,state,checked_at,error_code) '
            'VALUES(%s,%s,%s,%s,%s,%s,now(),%s) ON CONFLICT(provider) DO UPDATE SET state=EXCLUDED.state,'
            'checked_at=EXCLUDED.checked_at,error_code=EXCLUDED.error_code '
            'WHERE ops.ai_provider.model=%s AND ops.ai_provider.region=%s AND ops.ai_provider.base_url=%s '
            'AND ops.ai_provider.auth_method=%s AND ops.ai_provider.credential IS NOT DISTINCT FROM %s '
            'AND ops.ai_provider.updated_at IS NOT DISTINCT FROM %s RETURNING provider',
            (provider,row['model'],row['region'],row['base_url'],row['auth_method'],'error' if error else 'connected',error,
             row['model'],row['region'],row['base_url'],row['auth_method'],row.get('credential'),row['updated_at'])).fetchone()
        if not changed: raise ProblemException(409,'연결 정보가 변경됐습니다. 다시 확인해 주세요.')
        return public_provider(provider_row(conn,provider))

def run_or_error(conn, run_id):
    try: return results.resolve_run(conn,run_id)
    except results.RunNotFound: raise ProblemException(404,'완료된 분석을 찾을 수 없습니다.') from None

def evidence_projection(apis: list[dict]) -> list[dict]:
    projected=[]
    for index,a in enumerate(apis):
        # No hosts, IP values, base URL query, samples, body, headers or raw source code.
        values={
            'priority':{'grade':a['priority']['grade'],'status':a['priority']['status'],
                        'rule_version':a['priority']['rule_version'],'missing_inputs':a['priority']['missing_inputs']},
            'sources':a['sources'], 'spec_status':a['status'],
            'exposure':{'external':a['external'],'scope':a['access_scope'],'reachable':a['reachable'],
                        'gateway_bypass':a['gateway_bypass']},
            'authentication_declarations':a['access'],
            'sensitive_field_labels':{'labels':a['sensitive_labels'],'state':a['sensitive_state']},
            'usage_summary':a['usage'],
        }
        assessment = a['priority'].get('assessment')
        if assessment:
            values['priority'].update({k: assessment[k] for k in (
                'impact', 'reachability', 'matrix_rank', 'applied_rules', 'auth_conflict_direction')})
            if a['priority']['rule_version'] == PRIORITY_V5:
                values['priority'].update({k: assessment[k] for k in ('data_level', 'sensitive_write', 'checks')})
        facts=[{'id':f'E{index+1:03d}-{name}','field':name,'value':clean_tree(value)} for name,value in values.items()]
        projected.append({'api_key':a['api_key'],'api_ref':a['api_ref'],'service':clean(a['service']),
            'method':a['method'],'path':clean(a['path_template'].split('?')[0]),
            'grade':a['priority']['grade'],'priority_status':a['priority']['status'],'facts':facts})
    return projected

def models_of(row) -> list[str]:
    return [row['model'], *(row.get('extra_models') or [])]

def can_execute(row, model=None):
    if model is not None and model not in models_of(row):
        raise ProblemException(422,'이 제공자에 등록된 모델이 아닙니다. AI 설정에서 모델을 추가해 주세요.')
    try: providers.enforce_cost(row['provider'],model or row['model'],row.get('base_url') or '')
    except providers.ProviderError as exc: raise ProblemException(409,providers.ERRORS[exc.code]) from None
    if row['state']!='connected' or (row['provider']!='openai_compatible' and not credentials(row)):
        raise ProblemException(409,'설정에서 모델 연결을 먼저 확인해 주세요.')
