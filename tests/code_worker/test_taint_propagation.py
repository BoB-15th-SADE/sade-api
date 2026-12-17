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
