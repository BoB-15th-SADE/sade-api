"""A position describes a container at a point in time, not a permanent property of a source."""
import pytest

from tests.code_worker.test_library_models import _java, _kinds
from tests.code_worker.test_node_privacy import _express, _taint


def check(result, expected):
    assert (("email", "log") in _kinds(result)) == expected, result
    assert result["status"] == "complete", result


@pytest.mark.parametrize("body, expected", [
    ('l.remove(0); log.info(l.get(0));', True),
    ('l.remove(1); log.info(l.get(0));', False),
    ('l.add(0, "y"); log.info(l.get(2));', True),
    ('l.add(0, "y"); log.info(l.get(1));', False),
    ('l.set(1, "x"); log.info(l.get(1));', False),
    ('List<String> alias = l; alias.remove(0); log.info(l.get(0));', True),
    ('Collections.reverse(l); log.info(l.get(0));', True),
    ('Arrays.sort(a); log.info(a[0]);', True),
    ('String[] b = Arrays.copyOfRange(a, 1, 2); log.info(b[0]);', True),
    ('String[] b = Arrays.copyOfRange(a, 0, 1); log.info(b[0]);', False),
    ('log.info(List.of("x", email).subList(1, 2).get(0));', True),
    ('log.info(l.subList(0, 1).get(0));', False),
    ('log.info(l.get(0));', False),
    ('log.info(l.get(1));', True),
    ('String[] b = Arrays.copyOfRange(a, 1, 2); log.info(a[0]);', False),
    ('List<String> b = new ArrayList<>(l); b.remove(0); log.info(l.get(0));', False),
    ('drop(l); log.info(l.get(0));', True),
])
def test_java_index_after_transfer(body, expected):
    result = _java("""
        @GetMapping("/test") String test(@RequestParam String email) {
            List<String> l = new ArrayList<>(List.of("x", email));
            String[] a = {"zzz", email};
            """ + body + """
            return "";
        }
        private void drop(List<String> v) { v.remove(0); }
    """)
    check(result["/test"], expected)


@pytest.mark.parametrize("body, expected", [
    ("arr.shift(); console.log(arr[0]);", True),
    ("console.log(arr.shift());", False),
    ("arr.unshift('x'); console.log(arr[2]);", True),
    ("arr.unshift('x'); console.log(arr[1]);", False),
    ("console.log(arr.pop());", True),
    ("arr.splice(0, 1); console.log(arr[0]);", True),
    ("console.log(arr.slice(-1)[0]);", True),
    ("const c = [...arr]; console.log(c[0]);", False),
    ("const c = ['y', ...arr]; console.log(arr[0]);", False),
    ("arr.reverse(); console.log(arr[0]);", True),
    ("arr.sort(); console.log(arr[0]);", True),
    ("const alias = arr; alias.shift(); console.log(arr[0]);", True),
    ("const c = ['y', ...arr]; console.log(c[2]);", True),
    ("const c = ['y', ...arr]; console.log(c[1]);", False),
    ("console.log(arr.slice(1)[0]);", True),
    ("console.log(arr.slice(0, 1)[0]);", False),
    ("arr.slice(1); console.log(arr[0]);", False),
    ("console.log(arr[0]);", False),
    ("console.log(arr[1]);", True),
    ("drop(arr); console.log(arr[0]);", True),
])
def test_node_index_after_transfer(body, expected):
    result, _ = _taint(_express("""
        function drop(items) { items.shift(); }
        app.post('/test', (req, res) => {
            const arr = [];
            arr[0] = 'x';
            arr[1] = req.body.email;
            """ + body + """
        });
    """))
    check(result["POST", "/test"], expected)


@pytest.mark.parametrize("operation, expected", [
    ("log.info(l.stream().skip(1).toList().get(0));", True),
    ("log.info(l.stream().skip(1).toList().get(1));", False),
    ("log.info(l.stream().limit(1).toList().get(0));", False),
    ('log.info(l.stream().filter(v -> !v.equals("x")).toList().get(0));', True),
    ("l.stream().skip(1).toList(); log.info(l.get(0));", False),
    ("log.info(l.stream().toList().get(0));", False),
])
def test_java_stream_positions(operation, expected):
    result = _java("""
        @GetMapping("/test") String test(@RequestParam String email) {
            List<String> l = new ArrayList<>(List.of("x", email, "z"));
            """ + operation + """
            return "";
        }
    """)
    check(result["/test"], expected)


@pytest.mark.parametrize("operation", [
    "Iterator<String> it = l.iterator(); it.next(); it.remove();",
    "ListIterator<String> it = l.listIterator(); it.next(); it.remove();",
    "this.held = l; dropHeld();",
    "held = l; dropHeld();",
])
def test_java_collection_escapes_through_other_reference(operation):
    result = _java("""
        private List<String> held;
        private void dropHeld() { held.remove(0); }
        @GetMapping("/test") String test(@RequestParam String email, @RequestParam String phone) {
            List<String> l = new ArrayList<>(List.of("x", email));
            List<String> other = new ArrayList<>(List.of("x", phone));
            """ + operation + """
            log.info(l.get(0));
            log.info(other.get(0));
            return "";
        }
    """)["/test"]
    # Shared state may remain partial. Never lose email or widen the unrelated list.
    assert _kinds(result) == [("email", "log")], result


@pytest.mark.parametrize("operation, expected", [
    ("console.log(arr.filter(x => x !== 'x')[0]);", True),
    ("console.log(arr.filter(keep)[0]);", True),
    ("arr.filter(keep); console.log(arr[0]);", False),
    ("const o = {list: arr}; o.list.shift(); console.log(arr[0]);", True),
    ("const o = {arr}; o.arr.shift(); console.log(arr[0]);", True),
    ("const o = {}; o.list = arr; o.list.shift(); console.log(arr[0]);", True),
    ("const o = {list: arr}; o.list.shift(); console.log(o.list[0]);", True),
    ("const o = {list: arr.slice()}; o.list.shift(); console.log(arr[0]);", False),
])
def test_node_derived_array_and_object_reference(operation, expected):
    result, _ = _taint(_express("""
        function keep(v) { return v !== 'x'; }
        app.post('/test', (req, res) => {
            const arr = [];
            arr[0] = 'x';
            arr[1] = req.body.email;
            """ + operation + """
        });
    """))
    check(result["POST", "/test"], expected)


@pytest.mark.parametrize("factory, operation, expected", [
    ("mutableListOf", 'log.info(l.filter { it != "x" }[0])', True),
    ("mutableListOf", 'l.filter { it != "x" }; log.info(l[0])', False),
    ("mutableListOf", "l.removeAt(0); log.info(l[0])", True),
    ("mutableListOf", "l.removeAt(1); log.info(l[0])", False),
    ("mutableListOf", "val a = l; a.removeAt(0); log.info(l[0])", True),
    ("arrayOf", "l.reverse(); log.info(l[0])", True),
    ("arrayOf", "log.info(l.drop(1)[0])", True),
    ("arrayOf", "l.drop(1); log.info(l[0])", False),
    ("mutableListOf", "l.add(0, \"new\"); log.info(l[2])", True),
    ("mutableListOf", "l.add(0, \"new\"); log.info(l[1])", False),
    ("arrayOf", "log.info(l[0])", False),
    ("arrayOf", "log.info(l[1])", True),
])
def test_kotlin_collection_positions(factory, operation, expected):
    from tests.code_worker.test_kotlin_taint import _scan

    result, _ = _scan(f"""
        @PostMapping("/x")
        fun x(@RequestBody r: Req): String {{
            val l = {factory}("x", "y")
            l[1] = r.email
            {operation}
            return "ok"
        }}
    """)
    check(result, expected)


def test_fresh_nested_array_retains_independent_inner_positions():
    result = _java("""
        @GetMapping("/test") String test(@RequestParam String email, @RequestParam String phone) {
            String[][] matrix = new String[2][2];
            matrix[1] = new String[] { email, phone };
            log.info(matrix[1][0]);
            return "";
        }
    """)["/test"]
    assert _kinds(result) == [("email", "log")], result


def test_node_array_stored_before_first_write():
    result, _ = _taint(_express("""
        app.post('/test', (req, res) => {
            const arr = [];
            const box = {items: arr};
            arr[0] = 'x';
            arr[1] = req.body.email;
            box.items.shift();
            console.log(arr[0]);
        });
    """))
    check(result["POST", "/test"], True)


def test_unknown_position_still_holds_a_whole_value():
    result, _ = _taint(_express("""
        function move(a) { a.reverse(); }
        app.post('/test', (req, res) => {
            const a = [];
            a[1] = req.body.email;
            move(a);
            console.log(a[0]);
        });
    """))
    t = result["POST", "/test"]
    check(t, True)
    assert not t["findings"][0].get("fragment")


def test_kotlin_unknown_reordering_keeps_the_flow_and_uncertainty():
    from tests.code_worker.test_kotlin_taint import _scan

    t, _ = _scan("""
        @PostMapping("/x")
        fun x(@RequestBody r: Req): String {
            val items = mutableListOf("x", "y")
            items[1] = r.email
            items.rearrangeExternally()
            log.info(items[0])
            return "ok"
        }
    """)
    assert t["status"] == "partial" and ("email", "log") in _kinds(t), t


@pytest.mark.parametrize("body, expected", [
    # stored in another container, then edited through it
    ("const m = new Map(); m.set('k', arr); m.get('k').shift(); console.log(arr[0]);", True),
    ("const m = new Map(); m.set('k', arr); console.log(m.get('k')[1]);", True),
    ("const s = new Set(); s.add(arr); for (const v of s) { v.shift(); } console.log(arr[0]);", True),
    ("const h = []; h.push(arr); h[0].shift(); console.log(arr[0]);", True),
    # chosen by a condition: either array may be the one edited
    ("const o = { a: req.query.x ? arr : ['p', 'q'] }; o.a.shift(); console.log(arr[0]);", True),
    ("const o = { a: arr || [] }; o.a.shift(); console.log(arr[0]);", True),
    ("const o = {}; o.a = req.query.x ? arr : []; o.a.shift(); console.log(arr[0]);", True),
])
def test_node_index_after_escape_through_containers_and_choices(body, expected):
    result, _ = _taint(_express("""
        app.post('/test', (req, res) => {
            const arr = [];
            arr[0] = 'x';
            arr[1] = req.body.email;
            """ + body + """
        });
    """))
    assert (("email", "log") in _kinds(result["POST", "/test"])) == expected, result["POST", "/test"]
