from .test_node_scan import _apis, _app, _scan


def test_express_federated_entry_uses_registered_strategy_and_preserves_other_guards():
    files = _app("accounts", deps={"express": "4", "passport": "0.7", "passport-google-oauth20": "2"})
    files["app.js"] = """
const app = require('express')();
const passport = require('passport');
const {Strategy: Google} = require('passport-google-oauth20');
passport.use('signin', new Google({}, () => {}));
const done = (req,res) => res.redirect('/');
app.get('/start', passport.authenticate('signin', {scope:['email']}));
app.get('/callback', passport.authenticate('signin'), done);
app.get('/mixed', passport.authenticate('jwt'), passport.authenticate('signin'), done);
app.get('/strategies', passport.authenticate(['signin','jwt']), done);
app.get('/provider-array', passport.authenticate(['signin']), done);
app.get('/me', passport.authenticate('jwt'));
app.get('/unregistered', passport.authenticate('google'), done);
app.listen(3000);
"""
    rows = {a["path"]: a["code"] for a in _apis(_scan(files)).values()}
    for path in ("/start", "/callback", "/provider-array"):
        assert rows[path]["auth_evidence"]["mode"] == "anonymous"
        assert not rows[path]["access"]
    for path in ("/mixed", "/me"):
        assert rows[path]["access"]
        assert rows[path].get("auth_evidence", {}).get("mode") != "anonymous"
    for path in ("/unregistered", "/strategies"):
        assert rows[path]["auth_evidence"]["mode"] == "unknown"
        assert rows[path]["access_declarations"]["items"]
        assert not rows[path]["access"]
