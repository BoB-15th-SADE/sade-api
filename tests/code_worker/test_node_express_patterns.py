"""Common Express authentication patterns and their conservative boundaries."""

import pytest

from .test_node_express_auth import rows, scan


@pytest.mark.parametrize("redirect", [
    "return res.redirect('/login');",
    "return res.redirect(303, '/sign-in?next=/items');",
    "{ res.redirect('/signin'); return; }",
])
def test_express_session_login_redirect_requires_authentication(redirect):
    artifact = scan("function requireLogin(req,res,next) { if (!req.isAuthenticated()) " + redirect + " next(); }\n"
                    "app.get('/items',requireLogin,(req,res)=>res.json({ok:true}));")
    code = rows(artifact)["/items"]["code"]
    evidence = code["auth_evidence"]
    assert evidence["mode"] == "required"
    assert "request_ends_without_credential" in evidence["conditions"]
    assert any(check["kind"] == "credential_check" for check in evidence["checks"])
    assert evidence["declarations"]
    assert len(code["access"]) == 1
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["x-sade-authentication"] == "required"
    assert "security" not in operation


def test_express_session_user_login_redirect_in_an_inline_handler():
    artifact = scan("""
app.get('/items',(req,res)=>{
  const user = req.session.user;
  if (!user) return res.redirect('/login');
  res.json({ok:true});
});
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"


@pytest.mark.parametrize("body", [
    "if (!req.isAuthenticated()) return res.redirect('/help'); next();",
    "if (!req.isAuthenticated()) return res.redirect(destination); next();",
    "if (!req.isAuthenticated()) return res.redirect(200, '/login'); next();",
    "if (!req.isAuthenticated()) res.redirect('/login'); next();",
    "next(); if (!req.isAuthenticated()) return res.redirect('/login');",
    "if (preview) return next(); if (!req.isAuthenticated()) return res.redirect('/login'); next();",
    "if (enabled && !req.isAuthenticated()) return res.redirect('/login'); next();",
    "if (req.isAuthenticated()) return res.redirect('/login'); next();",
    "res.locals.redirect=()=>next(); if (!req.isAuthenticated()) return res.locals.redirect('/login'); next();",
])
def test_express_does_not_confirm_unproven_login_redirects(body):
    artifact = scan("function requireLogin(req,res,next) { " + body + " }\n"
                    "app.get('/items',requireLogin,(req,res)=>res.json({ok:true}));")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
