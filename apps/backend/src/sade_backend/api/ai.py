"""AI chat, saved conversations, context and official provider SDK configuration."""
from typing import Annotated
from fastapi import APIRouter, Path, Query, Response
from sade_backend import db, problems
from sade_backend.services import ai_assessments as service, ai_chat
from sade_backend.services import ai_models as m

router=APIRouter(prefix='/ai',tags=['ai-assessments'])

@router.get('/config')
def config():
    with db.connection() as conn: return service.get_config(conn)

@router.put('/context')
def save_context(body:m.ContextInput):
    with db.connection() as conn: return service.update_context(conn,body)

@router.put('/providers/{provider}')
def provider_save(provider:m.Provider,body:m.ProviderInput):
    with db.connection() as conn: return service.save_provider(conn,provider,body)

@router.delete('/providers/{provider}')
def provider_delete(provider:m.Provider):
    with db.connection() as conn: return service.delete_provider(conn,provider)

@router.post('/providers/{provider}/models', response_model=m.ProviderModels, responses=problems.responses(400, 409, 422, 429, 503))
def provider_models(provider:m.Provider,body:m.ModelsInput) -> m.ProviderModels:
    """Models the credential can use, from the provider. Typed credentials are used for this call only, not saved."""
    with db.connection() as conn: return service.list_provider_models(conn,provider,body)

@router.post('/providers/{provider}/test')
def provider_test(provider:m.Provider):
    return service.test_provider(provider)

@router.post('/chat', response_model=m.AssessmentChatReply, responses=problems.responses(404, 409, 422, 429, 503))
def chat(body: m.AssessmentChatInput, response: Response) -> m.AssessmentChatReply:
    """Send an explicit question to a connected model for a pinned analysis. The conversation is saved."""
    response.headers["Cache-Control"] = "no-store"
    return ai_chat.reply(body)

ChatId = Annotated[str, Path(pattern=r'^chat-[0-9a-f]{32}$')]

@router.get('/chats', response_model=m.ChatList, responses=problems.responses(404, 422))
def chats(run_id: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
          check_id: Annotated[str | None, Query(pattern=r'^3\.\d\.\d{1,2}-\d{1,2}$')] = None) -> m.ChatList:
    """Saved conversations about one completed run, newest first. Optionally only those started from one check."""
    return ai_chat.list_chats(run_id, check_id)

@router.get('/chats/{chat_id}', response_model=m.ChatDetail, responses=problems.responses(404, 422))
def chat_detail(chat_id: ChatId) -> m.ChatDetail:
    return ai_chat.get_chat(chat_id)

@router.delete('/chats/{chat_id}', status_code=204, responses=problems.responses(404, 422))
def chat_delete(chat_id: ChatId) -> None:
    ai_chat.delete_chat(chat_id)
