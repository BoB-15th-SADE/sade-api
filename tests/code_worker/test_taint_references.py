"""Java container identity must survive storage, lookup and later mutations."""
import pytest

from tests.code_worker.test_library_models import _java, _kinds


def scan(body):
    methods = """
        static class Holder {
            List<String> values;
            List<String> items() { return values; }
        }
        static class Envelope {
            final List<String> content;
            Envelope(List<String> input) { this.content = input; }
        }
        private void change(Holder holder) { holder.values.remove(0); }
        @GetMapping("/test") String test(@RequestParam String email, @RequestParam String phone,
                                        @RequestParam boolean flag) {
            List<String> data = new ArrayList<>(List.of("x", email));
            List<String> other = new ArrayList<>(List.of("x", phone));
            """ + body + """
            return "";
        }
    """
    return _java(methods)["/test"]


STORAGE = [
    ("Holder h = new Holder(); h.values = data;", "h.values"),
    ("Holder h = new Holder(); h.values = data;", "h.items()"),
    ("Envelope env = new Envelope(data);", "env.content"),
    ('Map<String,List<String>> m = new HashMap<>(); m.put("first", data);', 'm.get("first")'),
    ("List<List<String>> rows = new ArrayList<>(); rows.add(data);", "rows.get(0)"),
]


@pytest.mark.parametrize("store, reference", STORAGE)
@pytest.mark.parametrize("mutate", [False, True])
def test_java_indirect_reference(store, reference, mutate):
    operation = reference + ".remove(0);" if mutate else ""
    result = scan(store + operation + "log.info(data.get(0)); log.info(other.get(0));")
    assert _kinds(result) == ([("email", "log")] if mutate else []), result
    assert result["status"] == "complete", result


@pytest.mark.parametrize("store, reference", STORAGE)
def test_java_read_after_source_mutation(store, reference):
    result = scan(store + "data.remove(0); log.info(" + reference + ".get(0));")
    assert _kinds(result) == [("email", "log")] and result["status"] == "complete", result


@pytest.mark.parametrize("body", [
    'Holder h = new Holder(); h.values = data; h.values = other; h.items().remove(0);',
    'Map<String,List<String>> m = new HashMap<>(); m.put("a", data); m.put("a", other); m.get("a").remove(0);',
    'Map<String,List<String>> m = new HashMap<>(); m.put("a", data); m.put("b", other); m.get("b").remove(0);',
    'List<List<String>> rows = new ArrayList<>(); rows.add(data); rows.add(other); rows.get(1).remove(0);',
    'List<List<String>> rows = new ArrayList<>(); rows.add(data); rows.set(0, other); rows.get(0).remove(0);',
    'List<List<String>> rows = new ArrayList<>(); rows.add(data); rows.add(0, other); rows.get(0).remove(0);',
    'Holder h = new Holder(); h.values = other; List<String> alias = h.items(); alias.remove(0);',
])
def test_only_the_referenced_list_changes(body):
    result = scan(body + "log.info(data.get(0)); log.info(other.get(0));")
    assert _kinds(result) == [("phone", "log")] and result["status"] == "complete", result


def test_rebinding_the_original_name_does_not_redirect_a_reference():
    result = scan("""
        List<String> first = data;
        Envelope env = new Envelope(data);
        data = other;
        env.content.remove(0);
        log.info(data.get(0)); log.info(first.get(0));
    """)
    assert _kinds(result) == [("email", "log")] and result["status"] == "complete", result


def test_conditional_target_cannot_strongly_replace_both_lists():
    result = scan("""
        Holder h = new Holder();
        if (flag) { h.values = data; } else { h.values = other; }
        h.values.remove(0);
        log.info(data.get(0));
        log.info(other.get(0));
        log.info(data.get(1));
        log.info(other.get(1));
    """)
    assert sorted(f["source"]["field"] for f in result["findings"]) == ["email", "email", "phone", "phone"], result


def test_reference_join_and_reallocation():
    from sade_code_worker.scan.spring_boot.local_heap import LocalHeap
    h = LocalHeap()
    for site, name in enumerate(("left", "right", "row"), 1):
        h.allocate(name, site, "")
    h.link(3, "field", "list", frozenset({1}))
    branch = h.fork()
    branch.link(3, "field", "list", frozenset({2}))
    assert h.targets(3, "field", "list") == {1}
    joined = LocalHeap.join([h, branch], lambda *args: ())
    assert joined.targets(3, "field", "list") == {1, 2}
    joined.allocate("left", 1, "")
    assert joined.targets(3, "field", "list") == {None, 2}


def test_indexed_links_shift_and_dynamic_keys_remain_possible():
    from sade_code_worker.scan.spring_boot.local_heap import LocalHeap
    heap = LocalHeap()
    heap.link(1, "index", 0, frozenset({2}))
    heap.link(1, "index", 1, frozenset({3}))
    heap.shift(1, 0, -1)
    assert heap.targets(1, "index", 0) == {3}
    heap.shift(1, 0, 1)
    assert not heap.targets(1, "index", 0)
    assert heap.targets(1, "index", 1) == {3}
    heap.link(1, "key", None, frozenset({4}))
    assert heap.targets(1, "key", "name") == {4, None}
    assert heap.targets(1, "index", 1) == {3}


@pytest.mark.parametrize("body, expected", [
    ('Holder h = new Holder(); h.values = data; h.values.set(1, "ok"); log.info(data.get(1));', []),
    ('Holder h = new Holder(); h.values = data; h.items().add(0, "ok"); log.info(data.get(2));', ["email"]),
    ('Holder h = new Holder(); h.values = data; h.items().add(0, "ok"); log.info(data.get(1));', []),
    ('List<String> empty = new ArrayList<>(); Holder h = new Holder(); h.values = empty; '
     'h.items().add(email); log.info(empty.get(0));', ["email"]),
    ('Map<String,List<String>> m = new HashMap<>(); m.put("a", data); '
     'm.put("b", other); String key = flag ? "a" : "b"; m.get(key).remove(0); '
     'log.info(data.get(0)); log.info(other.get(0));', ["email", "phone"]),
    ('List<List<String>> rows = new ArrayList<>(); rows.add(data); rows.add(other); '
     'rows.remove(0); rows.get(0).remove(0); log.info(data.get(0)); log.info(other.get(0));', ["phone"]),
    ('List<List<String>> rows = new ArrayList<>(); rows.add(data); rows.add(other); '
     'Collections.reverse(rows); rows.get(0).remove(0); log.info(other.get(0));', ["phone"]),
    ('Holder h = new Holder(); h.values = data; change(h); log.info(data.get(0)); log.info(other.get(0));',
     ["email"]),
    ('Holder h = new Holder(); h.values = data; List<String> copy = new ArrayList<>(h.items()); '
     'copy.remove(0); log.info(data.get(0));', []),
])
def test_updates_via_stored_references(body, expected):
    result = scan(body)
    assert _kinds(result) == [(name, "log") for name in expected], result


def test_plain_setter_replaces_the_field_reference():
    result = _java("""
        static class Holder {
            List<String> values;
            void setValues(List<String> input) { this.values = input; }
        }
        @GetMapping("/test") String test(@RequestParam String email, @RequestParam String phone) {
            List<String> a = new ArrayList<>(List.of("x", email));
            List<String> b = new ArrayList<>(List.of("x", phone));
            Holder h = new Holder();
            h.values = a;
            h.setValues(b);
            h.values.remove(0);
            log.info(a.get(0)); log.info(b.get(0));
            return "";
        }
    """)["/test"]
    assert _kinds(result) == [("phone", "log")] and result["status"] == "complete", result


def test_conditional_removal_preserves_unaffected_prefix():
    result = scan("""
        Holder h = new Holder();
        if (flag) { h.values = data; } else { h.values = other; }
        h.values.remove(1);
        log.info(data.get(0)); log.info(other.get(0));
    """)
    assert _kinds(result) == [] and result["status"] == "complete", result


def test_mutation_through_nested_objects_leaves_siblings_unchanged():
    result = _java("""
        static class Box { String value; Box child; }
        @GetMapping("/test") String test(@RequestParam String email) {
            Box parent = new Box();
            Box child = new Box();
            parent.child = child;
            child.value = email;
            log.info(parent.child.value);
            log.info(parent.value);
            child.value = "clean";
            log.info(parent.child.value);
            return "";
        }
    """)["/test"]
    assert len(result["findings"]) == 1 and _kinds(result) == [("email", "log")], result
    assert result["status"] == "complete", result


@pytest.mark.parametrize("body, expected", [
    # a library call that hands back the argument object itself: edits through the result move its elements
    ("Optional.of(data).get().remove(0);", True),
    ("Optional.ofNullable(data).ifPresent(v -> v.remove(0));", True),
    ("Objects.requireNonNull(data).remove(0);", True),
    # a ternary stores either list: either one may be edited through the field
    ("Holder h = new Holder(); h.values = flag ? data : other; h.values.remove(0);", True),
    ("Holder h = new Holder(); h.values = flag ? other : data; h.values.remove(0);", True),
])
def test_edits_through_a_wrapped_or_chosen_reference(body, expected):
    result = scan(body + "log.info(data.get(0));")
    assert (("email", "log") in _kinds(result)) == expected, result
    assert result["status"] == "complete", result
