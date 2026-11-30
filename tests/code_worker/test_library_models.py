"""Library models of the privacy trace (A4): what JDK / Node built-in calls do with a personal value."""

import textwrap

from .test_node_privacy import TYPED, _express, _sinks, _taint
from .test_privacy_flows import scan

POM = "<project><artifactId>demo</artifactId></project>"


def _java(methods: str, imports: str = "", extra: dict | None = None) -> dict:
    """GET /<name> handlers taking @RequestParam String email (and a Req body for POST) -> {path: privacy_taint}."""
    controller = textwrap.dedent("""
        package demo;
        import java.util.*;
        import java.util.stream.*;
        import org.springframework.web.bind.annotation.*;
        """) + imports + textwrap.dedent("""
        @lombok.extern.slf4j.Slf4j
        @RestController
        public class C {
        """) + textwrap.indent(textwrap.dedent(methods), "    ") + "}\n"
    files = {"pom.xml": POM, "src/main/java/demo/C.java": controller,
             "src/main/java/demo/Req.java": "package demo;\n@lombok.Data\npublic class Req { private String email; private String plan; }\n",
             **(extra or {})}
    found = scan(files)
    return {api["path"]: api["code"]["privacy_taint"] for api in found["code_inventory.json"]["apis"]}


def _kinds(taint):
    return sorted({(finding["source"]["field"], finding["sink"]["kind"]) for finding in taint["findings"]})


def _state(taint):
    return taint["status"], _kinds(taint), taint["unresolved"]


def test_java_string_methods_keep_the_value_and_questions_do_not():
    got = _java("""
        @GetMapping("/keep") String keep(@RequestParam String email) { log.info(email.trim().toLowerCase()); return ""; }
        @GetMapping("/ask") String ask(@RequestParam String email) {
            if (email.isEmpty() || email.contains("@")) { log.info("n {}", email.length()); }
            return "";
        }
        @PostMapping("/getter") String getter(@RequestBody Req req) { log.info(req.getEmail().strip()); return ""; }
        @GetMapping("/concat") String concat(@RequestParam String email) { log.info("a".concat(email)); return ""; }
        """)
    assert _state(got["/keep"]) == ("complete", [("email", "log")], [])
    assert _state(got["/ask"]) == ("complete", [], [])
    assert _state(got["/getter"]) == ("complete", [("email", "log")], [])
    assert _state(got["/concat"]) == ("complete", [("email", "log")], [])


def test_java_string_builders_hold_what_is_appended():
    got = _java("""
        @GetMapping("/var") String var(@RequestParam String email) {
            StringBuilder sb = new StringBuilder();
            sb.append("e=").append(email);
            log.info(sb.toString());
            return "";
        }
        @GetMapping("/chain") String chain(@RequestParam String email) {
            log.info(new StringBuilder().append(email).reverse().toString());
            return "";
        }
        @GetMapping("/joiner") String joiner(@RequestParam String email) {
            StringJoiner j = new StringJoiner(",");
            j.add(email);
            log.info(j.toString());
            return "";
        }
        @GetMapping("/seeded") String seeded(@RequestParam String email) { log.info(new StringBuffer(email).toString()); return ""; }
        @GetMapping("/size") String size(@RequestParam String email) {
            StringBuilder sb = new StringBuilder(email);
            log.info("len {}", sb.length());
            return "";
        }
        """)
    for path in ("/var", "/chain", "/joiner", "/seeded"):
        assert _state(got[path]) == ("complete", [("email", "log")], []), path
    assert _state(got["/size"]) == ("complete", [], [])


def test_java_maps_lists_and_sets_give_back_what_was_put_in():
    got = _java("""
        @GetMapping("/list") String list(@RequestParam String email) {
            List<String> l = new ArrayList<>();
            l.add(email);
            log.info(l.get(0));
            return "";
        }
        @GetMapping("/other-key") String otherKey(@RequestParam String email) {
            Map<String, String> m = new HashMap<>();
            m.put("email", email);
            m.put("plan", "free");
            log.info(m.get("plan"));
            return "";
        }
        @GetMapping("/same-key") String sameKey(@RequestParam String email) {
            Map<String, String> m = new HashMap<>();
            m.put("email", email);
            log.info(m.get("email"));
            return "";
        }
        @GetMapping("/whole-map") String wholeMap(@RequestParam String email) {
            Map<String, String> m = new LinkedHashMap<>();
            m.put("email", email);
            log.info("{}", m);
            return "";
        }
        @GetMapping("/loop") String loop(@RequestParam String email) {
            for (String e : List.of(email)) { log.info(e); }
            return "";
        }
        @GetMapping("/set") String set(@RequestParam String email) {
            Set<String> s = new HashSet<>();
            s.add(email);
            log.info("{}", s.contains("x"));
            log.info("{}", s);
            return "";
        }
        @GetMapping("/map-of") Map<String, String> mapOf(@RequestParam String email) { return Map.of("email", email); }
        """)
    assert _state(got["/list"]) == ("complete", [("email", "log")], [])
    assert _state(got["/other-key"]) == ("complete", [], [])          # the literal key keeps entries apart
    for path in ("/same-key", "/whole-map", "/loop", "/set"):
        assert _state(got[path]) == ("complete", [("email", "log")], []), path
    assert _state(got["/map-of"]) == ("complete", [("email", "response")], [])


def test_java_streams_run_method_references_and_lambdas_on_the_elements():
    got = _java("""
        @GetMapping("/ref") String ref(@RequestParam String email) {
            List<String> l = List.of(email);
            l.stream().map(String::trim).forEach(log::info);
            return "";
        }
        @PostMapping("/getter-ref") String getterRef(@RequestBody Req req) {
            List<Req> all = List.of(req);
            all.stream().map(Req::getEmail).forEach(e -> log.info(e));
            return "";
        }
        @GetMapping("/lambda") List<String> lambda(@RequestParam String email) {
            List<String> l = List.of(email);
            return l.stream().map(e -> e.toUpperCase()).collect(Collectors.toList());
        }
        @GetMapping("/count") String count(@RequestParam String email) {
            List<String> l = List.of(email);
            log.info("n {}", l.stream().filter(e -> e.contains("@")).count());
            return "";
        }
        @GetMapping("/own") String own(@RequestParam String email) {
            List<String> l = List.of(email);
            l.stream().map(this::mask).forEach(log::info);
            return "";
        }
        private String mask(String value) { return value.substring(0, 2); }
        """)
    assert _state(got["/ref"]) == ("complete", [("email", "log")], [])
    assert _state(got["/getter-ref"]) == ("complete", [("email", "log")], [])
    assert _state(got["/lambda"]) == ("complete", [("email", "response")], [])
    assert _state(got["/count"]) == ("complete", [], [])
    assert _state(got["/own"]) == ("complete", [("email", "log")], [])    # the own method is read: a part is still there


def test_base64_is_an_encoding_not_a_transform():
    got = _java("""
        @GetMapping("/jdk") String jdk(@RequestParam String email) {
            log.info(Base64.getEncoder().encodeToString(email.getBytes()));
            return "";
        }
        @GetMapping("/spring") String spring(@RequestParam String email) {
            log.info(org.springframework.util.Base64Utils.encodeToString(email.getBytes()));
            return "";
        }
        @GetMapping("/codec") String codec(@RequestParam String email) {
            log.info(org.apache.commons.codec.binary.Base64.encodeBase64String(email.getBytes()));
            return "";
        }
        """)
    for path in ("/jdk", "/spring", "/codec"):
        assert _state(got[path]) == ("complete", [("email", "log")], []), path


def test_java_types_the_source_does_not_tell_stay_partial():
    got = _java("""
        @GetMapping("/object") String object(@RequestParam String email) { Object o = email; log.info(o.toString()); return ""; }
        @PostMapping("/render") String render(@RequestBody Req req) { log.info("r=" + req); return ""; }
        @GetMapping("/unknown") String unknown(@RequestParam String email) {
            List<String> l = List.of(email);
            l.stream().map(Helper.FN).forEach(log::info);
            return "";
        }
        """, extra={"src/main/java/demo/Helper.java": "package demo;\npublic class Helper { static java.util.function.Function<String, String> FN; }\n"})
    assert got["/object"]["status"] == "partial"
    # an object's own toString is not read: no quiet drop
    assert got["/render"]["status"] == "partial" and "object_rendering_unresolved" in got["/render"]["unresolved"]
    assert got["/unknown"]["status"] == "partial"


def test_a_class_of_the_scan_named_like_a_jdk_type_is_not_modelled():
    got = _java("""
        @GetMapping("/own") String own(@RequestParam String email) {
            Box b = new Box();
            b.add(email);
            return "";
        }
        """, extra={"src/main/java/demo/Box.java": "package demo;\npublic class Box { void add(String v) { } }\n"})
    assert got["/own"]["status"] == "complete"         # Box.add is read from source, not taken as a collection


def test_node_collections_base64_and_function_references():
    taints, _ = _taint(_express(
        TYPED + "function tidy(value: string) { return value.trim(); }\n"
        "app.post('/map', (req: { body: Signup }, res) => {\n"
        "  const m = new Map();\n  m.set('e', req.body.email);\n  res.json({ v: m.get('e') });\n});\n"
        "app.post('/set', (req: { body: Signup }, res) => {\n"
        "  const s = new Set();\n  s.add(req.body.email);\n  res.json({ n: s.has('x') });\n});\n"
        "app.post('/push', (req: { body: Signup }, res) => {\n"
        "  const list = [];\n  list.push(req.body.email);\n  console.log(list);\n  res.end();\n});\n"
        "app.post('/ref', (req: { body: Signup }, res) => { res.json({ v: [req.body.email].map(tidy) }); });\n"
        "app.post('/builtin', (req: { body: Signup }, res) => { res.json({ v: [req.body.email].map(String) }); });\n"
        "app.post('/btoa', (req: { body: Signup }, res) => { res.json({ v: btoa(req.body.email) }); });\n"
        "app.post('/buffer', (req: { body: Signup }, res) => {\n"
        "  res.json({ v: Buffer.from(req.body.email).toString('base64') });\n});\n"
        "app.post('/seeded', (req: { body: Signup }, res) => { res.json({ v: new Map([['e', req.body.email]]) }); });\n"))
    for path, sink in (("/map", "response"), ("/push", "log"), ("/ref", "response"), ("/builtin", "response"),
                       ("/btoa", "response"), ("/buffer", "response"), ("/seeded", "response")):
        assert taints[("POST", path)]["status"] == "complete", path
        assert _sinks(taints[("POST", path)]) == [("email", sink)], path
    assert taints[("POST", "/set")]["status"] == "complete" and taints[("POST", "/set")]["findings"] == []


def _fragment_flags(taint):
    return sorted((f["source"]["field"], f["sink"]["kind"], f.get("fragment", False)) for f in taint["findings"])


def test_a_part_of_the_value_is_kept_and_marked_fragment_by_what_the_code_does():
    got = _java("""
        @GetMapping("/real") String real(@RequestParam String email) { log.info(Masks.mask(email)); return ""; }
        @GetMapping("/fake") String fake(@RequestParam String email) { log.info(Masks.fakeMask(email)); return ""; }
        @GetMapping("/head") String head(@RequestParam String email) { log.info(email.substring(0, 3)); return ""; }
        @GetMapping("/builder") String builder(@RequestParam String email) {
            StringBuilder sb = new StringBuilder(email);
            sb.replace(1, 4, "***");
            log.info(sb.toString());
            return "";
        }
        @GetMapping("/both") String both(@RequestParam String email) { log.info(email.charAt(0) + email); return ""; }
        """, extra={"src/main/java/demo/Masks.java": textwrap.dedent("""
            package demo;
            public class Masks {
                static String mask(String email) {
                    int at = email.indexOf('@');
                    return email.charAt(0) + "***" + email.substring(at);
                }
                static String fakeMask(String email) { return email; }   // named like a mask, gives the value back
            }
            """)})
    assert got["/real"]["status"] == "complete" and _fragment_flags(got["/real"]) == [("email", "log", True)]
    assert _fragment_flags(got["/fake"]) == [("email", "log", False)]
    assert _fragment_flags(got["/head"]) == [("email", "log", True)]
    assert _fragment_flags(got["/builder"]) == [("email", "log", True)]
    assert _fragment_flags(got["/both"]) == [("email", "log", False)]     # the whole value is there too


def test_node_marks_a_part_of_the_value_fragment_too():
    taints, _ = _taint(_express(
        TYPED + "function mask(v: string) { return v.slice(0, 1) + '***' + v.slice(v.indexOf('@')); }\n"
        "function same(v: string) { return v; }\n"
        "app.post('/real', (req: { body: Signup }, res) => { console.log(mask(req.body.email)); res.end(); });\n"
        "app.post('/fake', (req: { body: Signup }, res) => { console.log(same(req.body.email)); res.end(); });\n"))
    assert _fragment_flags(taints[("POST", "/real")]) == [("email", "log", True)]
    assert _fragment_flags(taints[("POST", "/fake")]) == [("email", "log", False)]


def test_node_split_replace_and_match_may_leave_the_whole_value():
    taints, _ = _taint(_express(
        TYPED + "app.post('/split', (req: { body: Signup }, res) => { console.log(req.body.email.split(';')); res.end(); });\n"
        "app.post('/replace', (req: { body: Signup }, res) => { console.log(req.body.email.replace('x', 'y')); res.end(); });\n"
        "app.post('/match', (req: { body: Signup }, res) => { console.log(req.body.email.match(/.*/)); res.end(); });\n"
        "app.post('/slice', (req: { body: Signup }, res) => { console.log(req.body.email.slice(1)); res.end(); });\n"))
    for path, fragment in (("/split", False), ("/replace", False), ("/match", False), ("/slice", True)):
        assert _fragment_flags(taints[("POST", path)]) == [("email", "log", fragment)], path


def test_java_get_bytes_and_one_way_calls_are_judged_by_type_and_method():
    got = _java("""
        @GetMapping("/fed") String fed(@RequestParam String email) throws Exception {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            md.update(email.getBytes());
            log.info("id {}", md.digest());
            return "";
        }
        @GetMapping("/verify") String verify(@RequestParam String email) throws Exception {
            java.security.Signature sig = java.security.Signature.getInstance("SHA256withRSA");
            log.info("ok {}", sig.verify(email.getBytes()));
            return "";
        }
        @GetMapping("/raw") String raw(@RequestParam String email) {
            List items = new ArrayList();
            items.add(email);
            log.info("raw {}", items.get(0).getBytes());
            return "";
        }
        """)
    assert _state(got["/fed"]) == ("complete", [], [])                     # update feeds it, digest gives a hash
    assert got["/verify"]["status"] == "partial"                           # verify is not one of the one-way calls
    # an element of a raw list: not shown to be a String, so its getBytes is not judged (the value is kept)
    assert _state(got["/raw"]) == ("partial", [("email", "log")], ["call_target_unresolved"])


def test_java_writes_into_a_container_are_not_lost():
    got = _java("""
        @GetMapping("/replace") String replace(@RequestParam String email) {
            StringBuilder sb = new StringBuilder("x");
            sb.replace(0, 1, email);
            log.info(sb.toString());
            return "";
        }
        @GetMapping("/param") String param(@RequestParam String email) {
            List<String> l = new ArrayList<>();
            fill(l, email);
            log.info(l.toString());
            return "";
        }
        void fill(List<String> out, String e) { out.add(e); }
        @GetMapping("/alias") String alias(@RequestParam String email) {
            List<String> a = new ArrayList<>();
            List<String> b = a;
            b.add(email);
            log.info(a.toString());
            return "";
        }
        @GetMapping("/own") String own(@RequestParam String email) {
            List<String> a = new ArrayList<>();
            a.add(email);
            log.info(a.toString());
            return "";
        }
        """)
    assert ("email", "log") in _kinds(got["/replace"]) and got["/replace"]["status"] == "complete"
    for path in ("/param", "/alias"):          # written through a parameter or an alias: not followed, said
        assert got[path]["status"] == "partial" and "object_mutation_unresolved" in got[path]["unresolved"]
    assert _state(got["/own"])[0] == "complete"
