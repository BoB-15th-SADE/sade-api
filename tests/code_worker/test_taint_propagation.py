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
