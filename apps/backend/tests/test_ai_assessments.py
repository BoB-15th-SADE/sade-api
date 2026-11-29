"""Evidence boundaries, cost control and saved chats, using a dedicated *_test database only."""
import json
from uuid import uuid4
import pytest
from sade_backend import api_ref
from sade_backend.dev.fake_results import api, fake_services, insert_run
from sade_backend.services import ai_assessments as service, ai_models as m, ai_providers as providers

def test_projection_excludes_raw_secrets_and_preserves_unknown():
    from sade_backend.models import ApiListItem
    raw=api('user-service','GET','/customers/{id}',sources='log',status='unknown')
    raw.update({'sade.code':{'secret':'DO-NOT-SEND'},'raw_body':'DO-NOT-SEND',
        'sade.access':{'auth':{'code':'unknown','spec':'unknown','log':'unknown'},'auth_summary':'unknown','scope':None}})
    parsed=ApiListItem.model_validate({**raw,'api_ref':api_ref.encode(raw['sade.api_key'])}).model_dump(mode='json')
    evidence=service.evidence_projection([parsed]); text=json.dumps(evidence)
    assert 'DO-NOT-SEND' not in text and 'raw_body' not in text and 'hosts' not in text
    assert 'unknown' in text and evidence[0]['grade'] is None

def test_free_only_blocks_every_other_provider_and_model(monkeypatch):
    monkeypatch.setenv('SADE_AI_FREE_ONLY','1')
    providers.enforce_cost('gemini',providers.FREE_MODEL)
    for provider,model in [('openai','gpt-4.1-mini'),('bedrock','amazon.nova-lite-v1:0'),('gemini','gemini-4-carbon')]:
        with pytest.raises(providers.ProviderError,match='free_only'): providers.enforce_cost(provider,model)

def test_framework_and_document_redaction():
    assert len(service.FRAMEWORK['controls'])==41
    assert len({c['id'] for c in service.FRAMEWORK['controls']})==41
    assert all(c['url'].startswith('https://wikidocs.net/') and c['content'] for c in service.FRAMEWORK['controls'])
    assert 'keep-secret' not in service.clean('password=keep-secret\nAPI_KEY=keep-secret\nBearer keep-secret')

def test_serving_schema_stays_small_but_received_output_is_still_bounded():
    from pydantic import ValidationError
    wire=providers.serving_schema(m.AssessmentChatAnswer)
    assert 'maxLength' not in json.dumps(wire) and 'minLength' not in json.dumps(wire)
    with pytest.raises(ValidationError):
        m.AssessmentChatAnswer.model_validate({'answer':'x'*3001})

def test_a_local_compatible_server_may_have_no_key(monkeypatch):
    monkeypatch.setenv('SADE_AI_FREE_ONLY','0')
    row={'provider':'openai_compatible','model':'qwen3:8b','state':'connected','credential':None}
    service.can_execute(row)
    with pytest.raises(service.ProblemException): service.can_execute({**row,'provider':'openai'})


@pytest.fixture
def ai_fixture(conn,client,monkeypatch):
    run='ai-test-'+uuid4().hex
    payloads=[api('user-service','GET','/ai-test/public',sources='log',status='unknown'),api('user-service','POST','/ai-test/private',sources='code',status='unknown')]
    insert_run(conn,run,payloads,fake_services(),latest=False)
    conn.execute('DELETE FROM ops.ai_provider')
    conn.execute("UPDATE ops.ai_context SET business_context='',infrastructure_md='',infrastructure_filename='',active_provider='gemini'")
    monkeypatch.setenv('SADE_AI_GEMINI_KEY','test-key-not-a-real-credential');monkeypatch.setenv('SADE_AI_FREE_ONLY','1')
    seen=[]
    def fake_generate(provider,model,credential,region,system,payload,schema,**kwargs):
        if schema is service.Ping: return schema(ok=True),{'input_tokens':1,'output_tokens':1}
        seen.append(payload)
        return schema(answer='GET /ai-test/public 을 먼저 보세요.'),{'input_tokens':20,'output_tokens':10}
    monkeypatch.setattr(providers,'generate',fake_generate)
    assert client.post('/api/v1/ai/providers/gemini/test').json()['state']=='connected'
    yield run,seen
    conn.execute('DELETE FROM ops.ai_chat WHERE run_id=%s',(run,))
    conn.execute('DELETE FROM result.inventory WHERE run_id=%s',(run,))
    conn.execute('DELETE FROM result.service WHERE run_id=%s',(run,))
    conn.execute('DELETE FROM result.run WHERE run_id=%s',(run,))

def test_chat_is_saved_continued_listed_by_check_and_deleted(conn,client,ai_fixture):
    run,seen=ai_fixture
    first=client.post('/api/v1/ai/chat',json={'run_id':run,'question':'4.1-1 왜 문제야? password=keep-secret','check_id':'4.1-1'})
    assert first.status_code==200,first.text
    chat_id=first.json()['chat_id']
    assert first.json()['provider']=='gemini' and first.json()['api_links']
    assert seen[0]['asked_about_check']=='4.1-1' and seen[0]['framework']['shown_checks'][0]['id']=='4.1-1'
    second=client.post('/api/v1/ai/chat',json={'run_id':run,'question':'어떻게 고쳐?','chat_id':chat_id})
    assert second.json()['chat_id']==chat_id
    assert seen[1]['previous_turns'][0]['answer']=='GET /ai-test/public 을 먼저 보세요.'
    detail=client.get(f'/api/v1/ai/chats/{chat_id}').json()
    assert [t['question'] for t in detail['items']]==['4.1-1 왜 문제야? password=[제거]','어떻게 고쳐?']
    assert detail['items'][0]['api_links'][0]['start']==4
    assert [c['id'] for c in client.get('/api/v1/ai/chats',params={'run_id':run,'check_id':'4.1-1'}).json()['items']]==[chat_id]
    assert client.get('/api/v1/ai/chats',params={'run_id':run,'check_id':'2.1-1'}).json()['items']==[]
    assert client.delete(f'/api/v1/ai/chats/{chat_id}').status_code==204
    assert client.get(f'/api/v1/ai/chats/{chat_id}').status_code==404

def test_chat_needs_a_connected_model(conn,client,ai_fixture):
    run,_=ai_fixture
    response=client.post('/api/v1/ai/chat',json={'run_id':run,'question':'질문','provider':'openai'})
    assert response.status_code==409

def test_free_only_runs_a_local_compatible_server_but_not_a_hosted_one(monkeypatch):
    monkeypatch.setenv('SADE_AI_FREE_ONLY','1')
    for url in ['http://host.docker.internal:11434/v1','http://localhost:8000/v1','http://10.0.3.7/v1','http://ollama:11434/v1',
                'http://llm.corp.internal/v1']:
        assert providers.is_local_endpoint(url), url
        providers.enforce_cost('openai_compatible','qwen3:8b',url)
    for url in ['https://openrouter.ai/api/v1','https://api.together.xyz/v1','http://8.8.8.8/v1','']:
        assert not providers.is_local_endpoint(url), url
        with pytest.raises(providers.ProviderError,match='free_only'): providers.enforce_cost('openai_compatible','m',url)

def test_a_bad_secret_key_is_named_instead_of_a_bare_server_error(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sade_backend import problems
    from sade_common import secrets
    monkeypatch.setenv('SADE_SECRET_KEY','A'*43)
    with pytest.raises(secrets.SecretKeyError,match='44 characters'): secrets.check_key()
    app=FastAPI(); problems.install(app)
    @app.get('/save')
    def save(): return secrets.encrypt('token')
    response=TestClient(app,raise_server_exceptions=False).get('/save')
    assert response.status_code==500 and 'SADE_SECRET_KEY' in response.json()['detail']
    monkeypatch.delenv('SADE_SECRET_KEY')
    with pytest.raises(secrets.SecretKeyError,match='not set'): secrets.check_key()
