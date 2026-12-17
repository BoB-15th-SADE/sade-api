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
