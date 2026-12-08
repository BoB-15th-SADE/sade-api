"""Classes of libraries the scan reads as if they were project code: FastAPI's own dependency classes whose
signature decides the request (OAuth2PasswordRequestForm is a form of username and password, and rejects nothing).
Each is the library's __init__ signature as published (fastapi/security/oauth2.py), without its docs."""

from functools import cache

from sade_code_worker.scan.python.source import Module, parse

FASTAPI_OAUTH2 = '''from typing import Annotated, Union
from fastapi.param_functions import Form


class OAuth2PasswordRequestForm:
    def __init__(
        self,
        *,
        grant_type: Annotated[Union[str, None], Form(pattern="^password$")] = None,
        username: Annotated[str, Form()],
        password: Annotated[str, Form(json_schema_extra={"format": "password"})],
        scope: Annotated[str, Form()] = "",
        client_id: Annotated[Union[str, None], Form()] = None,
        client_secret: Annotated[Union[str, None], Form(json_schema_extra={"format": "password"})] = None,
    ):
        self.grant_type = grant_type
        self.username = username
        self.password = password
        self.scopes = scope.split()
        self.client_id = client_id
        self.client_secret = client_secret


class OAuth2PasswordRequestFormStrict(OAuth2PasswordRequestForm):
    def __init__(
        self,
        grant_type: Annotated[str, Form(pattern="^password$")],
        username: Annotated[str, Form()],
        password: Annotated[str, Form(json_schema_extra={"format": "password"})],
        scope: Annotated[str, Form()] = "",
        client_id: Annotated[Union[str, None], Form()] = None,
        client_secret: Annotated[Union[str, None], Form(json_schema_extra={"format": "password"})] = None,
    ):
        super().__init__(grant_type=grant_type, username=username, password=password, scope=scope,
                         client_id=client_id, client_secret=client_secret)
'''
# the import paths a project names them by -> (module text, its file name)
SOURCES = {"fastapi.security": FASTAPI_OAUTH2, "fastapi.security.oauth2": FASTAPI_OAUTH2}


@cache
def _module(text: str) -> Module:
    return parse("<fastapi>/security/oauth2.py", text, "fastapi.security.oauth2")


def library_class(target: str, attribute: str | None):
    """("class", module, node) for a library class read from its published signature; None for any other name."""
    text = SOURCES.get(target)
    module = _module(text) if text is not None and attribute is not None else None
    node = module.classes.get(attribute) if module is not None else None
    return ("class", module, node) if node is not None else None
