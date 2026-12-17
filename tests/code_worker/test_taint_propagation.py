"""Privacy regressions independent of external benchmark names and labels."""
from tests.code_worker.test_java_taint_patterns import _app


def review(body, extra="", types="class Parcel { String address; String note; }"):
    return _app('@PostMapping("/x") void x(@RequestParam String phone, @RequestParam boolean flag) {'
                + body + '}' + extra, types)[1]


def logs(t):
    return [f["source"]["field"] for f in t["findings"] if f["sink"]["kind"] == "log"]


def test_local_heap_fields_and_overwrite():
    t = review("""Parcel p = new Parcel();
        p.address = phone;
        log.info(p.note);
        log.info(p.address);
        p.address = "removed";
        log.info(p.address);""")
    assert t["status"] == "complete" and logs(t) == ["phone"], t


def test_heap_branches_do_not_share_mutations():
    t = review("""Parcel p = new Parcel();
        if (flag) { p.note = phone; } else { log.info(p.note); }
        log.info(p.note);""")
    assert logs(t) == ["phone"], t


def test_alias_observes_updates_but_rebinding_detaches():
    t = review("""Parcel original = new Parcel();
        Parcel second = original;
        original.note = phone;
        log.info(second.note);
        second = new Parcel();
        second.address = phone;
        log.info(original.address);""")
    assert t["status"] == "complete" and logs(t) == ["phone"], t


def test_direct_object_aliases_across_frontends():
    from tests.code_worker.test_taint_accuracy import _scan
    from tests.code_worker.test_php_privacy import laravel
    from tests.code_worker.test_kotlin_taint import _scan as kotlin
    files = {
        "main.py": """from fastapi import FastAPI
app = FastAPI()
class Box:
    pass
@app.get("/read")
def read(phone: str):
    x = Box()
    y = x
    x.note = phone
    print(y.note)
""",
        "requirements.txt": "fastapi\nuvicorn\n",
    }
    cases = [_scan(files), laravel("Route::post('/order', [C::class, 'run']);", """
class Box { public $note; }
class C { public function run(Request $request) {
    $x = new Box(); $y = $x;
    $x->note = $request->input('phone');
    error_log($y->note);
} }""")]
    for ext in ("ts", "js"):
        cases.append(_scan({"package.json": '{"name":"example","dependencies":{"express":"4"}}',
                            "app." + ext: """const app = require('express')();
app.get('/x', (req,res) => {
  const a = { note: '' };
  const b = a;
  a.note = req.query.phone;
  console.log(b.note);
});
app.listen(8080);"""}))
    assert [logs(case["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]) for case in cases] == [["phone"]]*4
    t, _ = kotlin("""    @GetMapping("/x")
    fun read(@RequestParam phone: String) {
        val a = Member()
        val b = a
        a.note = phone
        log.info("{}", b.note)
    }""")
    assert logs(t) == ["phone"], t


def test_indices_isolate_elements_and_preserve_unknown_reads():
    t = review("""String[] box = new String[]{phone, "public"};
        log.info(box[1]);
        log.info(box[flag ? 0 : 1]);
        box[0] = "removed";
        log.info(box[0]);
        box[flag ? 0 : 1] = phone;
        log.info(box[1]);""")
    assert logs(t) == ["phone", "phone"], t


def test_list_and_map_replacement():
    t = review("""List<String> codes = List.of(phone, "empty");
        log.info(codes.get(1));
        log.info(codes.get(0));
        Map<String,String> fields = new HashMap<>();
        fields.put("country", phone);
        fields.put("country", "KR");
        log.info(fields.get("country"));""")
    assert logs(t) == ["phone"], t


def test_javascript_array_fields_keep_the_index():
    from tests.code_worker.test_node_privacy import _taint
    t, _ = _taint({"package.json": '{"name":"orders","dependencies":{"express":"4"}}',
                    "app.js": """const app = require('express')();
app.get('/store', (req,res) => {
  const data = [{note:''},{note:''}];
  data[1].note = req.query.phone;
  console.log(data[0].note);
  console.log(data[1].note);
});
app.listen(8080);"""})
    assert logs(t['GET', '/store']) == ["phone"]


def test_allocated_override_wins_over_declared_type():
    t = review("""Base renderer = new Hide();
        Base alias = renderer;
        log.info(alias.render(phone));""", types="""
        class Base { String render(String raw) { return raw; } }
        class Hide extends Base { String render(String raw) { return "-"; } }
        """)
    assert t["status"] == "complete" and not logs(t), t
    t = review("""Base renderer = new Show();
        log.info(renderer.render(phone));""", types="""
        class Base { String render(String raw) { return "-"; } }
        class Show extends Base { String render(String raw) { return raw; } }
        """)
    assert t["status"] == "complete" and logs(t) == ["phone"], t


def test_php_named_local_function_dispatch():
    from tests.code_worker.test_php_privacy import laravel
    a = laravel("Route::post('/order', [C::class, 'run']);", """
function choose($left, $right) { return $right; }
class C { public function run(Request $request) {
    $raw = $request->input('phone');
    error_log(choose(right: $raw, left: 'x'));
    error_log(choose($raw, 'x'));
} }""")
    t = a["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]
    assert t["status"] == "complete" and logs(t) == ["phone"], t


def python_review(program):
    from tests.code_worker.test_taint_accuracy import _scan
    files = {"requirements.txt": "fastapi\nuvicorn\n",
             "main.py": "from fastapi import FastAPI\napp = FastAPI()\n" + program}
    return _scan(files)["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]


def test_delayed_functions_keep_separate_environments():
    t = python_review("""
def prepare(data):
    def deliver():
        print(data)
    return deliver
@app.get("/notify")
def notify(phone: str):
    first = prepare(phone)
    second = prepare("public")
    second()
    first()
    unused = lambda: print(phone)
""")
    assert t["status"] == "complete" and logs(t) == ["phone"], t


def test_callback_parameter_field_and_lambda():
    t = python_review("""
class Config:
    pass
def submit(callback, data):
    callback(data)
def record(value):
    print(value)
@app.get("/notify")
def notify(phone: str):
    opts = Config()
    opts.output = record
    submit(opts.output, phone)
    opts.output = lambda value: print("hidden")
    opts.output(phone)
    submit(lambda raw: print(raw), phone)
""")
    assert t["status"] == "complete" and logs(t) == ["phone", "phone"], t


def test_returned_js_function_runs_only_when_called():
    from tests.code_worker.test_node_privacy import _taint
    t, _ = _taint({"package.json": '{"name":"orders","dependencies":{"express":"4"}}',
                    "app.js": """const app = require('express')();
function later(contact) {
  const copy = contact;
  return () => console.log(copy);
}
app.get('/store', (req,res) => {
  const unused = later(req.query.email);
  const send = later(req.query.phone);
  send();
});
app.listen(8080);"""})
    assert logs(t['GET', '/store']) == ["phone"]


def test_loop_entry_requires_proof():
    t = review("""String copy = phone;
        for (int index = 4; index > 2; index--) { copy = "cut"; }
        log.info(copy);
        for (int i = 3; i < 1; i++) { log.info(phone); }
        copy = phone;
        for (int j = 0; flag; j++) { copy = ""; }
        log.info(copy);""")
    assert logs(t) == ["phone"], t


def test_opposite_guards_are_exclusive_unless_reassigned():
    t = review("""String copy = "";
        if (flag) { copy = phone; }
        if (!flag) { log.info(copy); }
        if (flag) { flag = false; }
        if (!flag) { log.info(copy); }""")
    assert logs(t) == ["phone"], t


def test_only_feasible_python_paths():
    t = python_review("""
@app.get("/x")
def route(phone: str, flag: bool):
    if False:
        print(phone)
    elif flag:
        print(phone)
    if True:
        copy = ""
    else:
        copy = phone
    print(copy)
""")
    assert logs(t) == ["phone"], t


def test_js_first_iteration_and_break_join():
    from tests.code_worker.test_node_privacy import _taint
    t, _ = _taint({"package.json": '{"name":"orders","dependencies":{"express":"4"}}',
                    "app.js": """const app = require('express')();
app.get('/store', (req,res) => {
  let a = req.query.email;
  let b = req.query.phone;
  for (let pos = 1; pos <= 6; pos++) {
    a = "";
    if (req.query.skip) break;
    b = "";
  }
  console.log(a);
  console.log(b);
});
app.listen(8080);"""})
    assert logs(t['GET', '/store']) == ["phone"]


def test_typed_loop_initializer():
    import tree_sitter_typescript
    from tree_sitter import Language, Parser
    from sade_code_worker.scan.control_flow import loop_entry
    parser = Parser(Language(tree_sitter_typescript.language_typescript()))
    node = parser.parse(b"for (let j: number = 8; j >= 2; j--) {}").root_node.named_children[0]
    assert loop_entry(node, lambda n: n.text.decode(), "initializer") is True


def test_recursive_summary_distinguishes_arguments_and_depth():
    t = python_review("""
def rotate(a, b, remaining):
    if remaining <= 0:
        return a
    return rotate(b, a, remaining - 1)
@app.get("/x")
def route(phone: str):
    print(rotate(phone, "", 4))
    print(rotate(phone, "", 3))
    print(rotate("", phone, 3))
""")
    assert t["status"] == "complete" and logs(t) == ["phone", "phone"], t
    assert [f["sink"]["line"] for f in t["findings"]] == [10, 12]


def test_recursive_cycle_with_unknown_depth_and_alternative_base():
    t = review("""log.info(pick("", phone, flag ? 1 : 2));""", """
    private String pick(String a, String b, int more) {
        if (more == 0) return a;
        return pick(b, a, more - 1);
    }""")
    assert t["status"] == "complete" and logs(t) == ["phone"], t


def test_recursive_effects_and_divergence_are_not_summarized_as_clean():
    for body in ('print(value)\n    return walk(value, remaining - 1)',
                 'if remaining == 0:\n        return value\n    return walk(value, remaining + 1)'):
        t = python_review("""
def walk(value, remaining):
    """ + body + """
@app.get("/x")
def route(phone: str):
    print(walk(phone, 1))
""")
        assert t["status"] == "partial", t
