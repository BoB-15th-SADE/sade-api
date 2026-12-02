"""What JDK (and two Base64 library) calls do with a personal value, for the privacy trace (privacy_flows.py).

A call is modelled only when the receiver's type is known from the source (a local, parameter or field
declaration, a getter's return type, a generic element type, a static class reference) and is the JDK type, not a
class of the scan with the same name. Then:

  keep      the result holds the value (email.trim(), sb.toString(), list.get(0), Base64 encode / decode)
  test      the result answers a question about it (email.isEmpty(), list.contains(x)): not the value
  add       the receiver now holds the arguments too (sb.append(x), list.add(x), map.put(k, v))
  function  a function argument runs on the elements (stream.map(String::trim), list.forEach(log::info))

Anything else on such a type is not modelled and stays unresolved (partial), as for any call the scan does not read.
A collection holds the union of what was put in; a map entry put with a literal key is kept under that key.
"""

import re

STRING = "String"
BUILDER = "builder"
COLLECTION = "collection"
MAP = "map"
ENTRY = "entry"
STREAM = "stream"
OPTIONAL = "optional"
ITERATOR = "iterator"
B64_CODER = "base64"
JSON_MAPPER = "json"
REACTIVE = "reactive"
STATIC = "static"

# qualified JDK type -> kind
_TYPES = {
    "java.lang.String": STRING, "java.lang.CharSequence": STRING,
    "java.lang.StringBuilder": BUILDER, "java.lang.StringBuffer": BUILDER, "java.util.StringJoiner": BUILDER,
    **{f"java.util.{name}": COLLECTION for name in (
        "List", "ArrayList", "LinkedList", "Collection", "Set", "HashSet", "LinkedHashSet", "TreeSet", "SortedSet",
        "NavigableSet", "Queue", "Deque", "ArrayDeque", "Vector", "Stack", "SequencedCollection", "SequencedSet")},
    "java.lang.Iterable": COLLECTION, "java.util.concurrent.CopyOnWriteArrayList": COLLECTION,
    **{f"java.util.{name}": MAP for name in (
        "Map", "HashMap", "LinkedHashMap", "TreeMap", "SortedMap", "NavigableMap", "Hashtable", "SequencedMap")},
    "java.util.concurrent.ConcurrentHashMap": MAP, "java.util.concurrent.ConcurrentMap": MAP,
    "java.util.Map.Entry": ENTRY, "java.util.Iterator": ITERATOR, "java.util.ListIterator": ITERATOR,
    "java.util.stream.Stream": STREAM, "java.util.Optional": OPTIONAL,
    "java.util.Base64.Encoder": B64_CODER, "java.util.Base64.Decoder": B64_CODER,
    "com.fasterxml.jackson.databind.ObjectMapper": JSON_MAPPER, "com.fasterxml.jackson.databind.ObjectWriter": JSON_MAPPER,
    "reactor.core.publisher.Mono": REACTIVE, "reactor.core.publisher.Flux": REACTIVE,
}
_JAVA_LANG = {"String", "CharSequence", "StringBuilder", "StringBuffer", "Iterable", "Objects"}
# static classes whose methods are modelled
STATICS = {"java.util.List", "java.util.Set", "java.util.Map", "java.util.Arrays", "java.util.Collections",
           "java.util.stream.Stream", "java.util.stream.Collectors", "java.util.Optional", "java.util.Objects",
           "java.lang.String", "java.util.Base64", "org.springframework.util.Base64Utils",
           "org.apache.commons.codec.binary.Base64", "java.lang.Objects", "org.apache.commons.lang3.StringUtils",
           "org.springframework.util.StringUtils", "org.springframework.util.ObjectUtils",
           "reactor.core.publisher.Mono", "reactor.core.publisher.Flux"}

STRING_KEEP = {"toLowerCase", "toUpperCase", "trim", "strip", "stripLeading", "stripTrailing", "substring",
               "subSequence", "replace", "replaceAll", "replaceFirst", "concat", "intern", "toString", "repeat",
               "formatted", "split", "toCharArray", "charAt", "chars", "codePoints", "lines", "indent",
               "translateEscapes", "describeConstable"}
# a part of the value is left, not all of it (masking cuts and replaces): the flow is kept, marked fragment
STRING_FRAGMENT = {"substring", "subSequence", "charAt", "split", "replace", "replaceAll", "replaceFirst", "chars",
                   "codePoints"}
STRING_TEST = {"equals", "equalsIgnoreCase", "isEmpty", "isBlank", "length", "contains", "startsWith", "endsWith",
               "indexOf", "lastIndexOf", "matches", "compareTo", "compareToIgnoreCase", "hashCode", "contentEquals",
               "regionMatches", "codePointAt", "codePointCount"}
BUILDER_ADD = {"append", "insert", "add", "appendCodePoint"}
BUILDER_FRAGMENT = {"replace", "delete", "deleteCharAt", "setCharAt", "setLength"}     # cuts what the builder holds
BUILDER_KEEP = {"toString", "substring", "subSequence", "reverse", "chars", "charAt", "getChars"}
BUILDER_KEEP_FRAGMENT = {"substring", "subSequence", "charAt", "getChars"}
BUILDER_TEST = {"length", "isEmpty", "indexOf", "lastIndexOf", "capacity", "compareTo", "equals", "hashCode"}
COLLECTION_ADD = {"add", "addAll", "offer", "offerFirst", "offerLast", "push", "addFirst", "addLast", "set"}
COLLECTION_KEEP = {"get", "getFirst", "getLast", "peek", "peekFirst", "peekLast", "poll", "pollFirst", "pollLast",
                   "pop", "element", "remove", "removeFirst", "removeLast", "first", "last", "iterator",
                   "listIterator", "toArray", "subList", "reversed", "stream", "parallelStream", "toString",
                   "descendingIterator", "headSet", "tailSet", "subSet", "floor", "ceiling", "higher", "lower"}
COLLECTION_TEST = {"size", "isEmpty", "contains", "containsAll", "indexOf", "lastIndexOf", "equals", "hashCode",
                   "clear", "removeAll", "retainAll"}
MAP_ADD = {"put", "putIfAbsent", "putAll", "merge", "putFirst", "putLast"}
MAP_KEEP = {"get", "getOrDefault", "remove", "values", "keySet", "entrySet", "toString", "firstEntry", "lastEntry",
            "pollFirstEntry", "pollLastEntry", "sequencedValues", "sequencedKeySet", "sequencedEntrySet"}
MAP_TEST = {"size", "isEmpty", "containsKey", "containsValue", "equals", "hashCode", "clear"}
ENTRY_KEEP = {"getKey", "getValue", "toString"}
ITERATOR_KEEP = {"next", "previous"}
ITERATOR_TEST = {"hasNext", "hasPrevious", "nextIndex", "previousIndex"}
STREAM_SAME = {"filter", "sorted", "distinct", "limit", "skip", "peek", "boxed", "parallel", "sequential", "unordered",
               "onClose", "takeWhile", "dropWhile"}
STREAM_MAP = {"map", "mapToObj", "flatMap", "mapMulti"}
STREAM_KEEP = {"toList", "toArray", "findFirst", "findAny", "min", "max", "iterator", "reduce", "collect"}
STREAM_TEST = {"count", "anyMatch", "allMatch", "noneMatch"}
STREAM_EACH = {"forEach", "forEachOrdered"}
OPTIONAL_KEEP = {"get", "orElse", "orElseThrow", "or", "stream", "toString"}
OPTIONAL_MAP = {"map", "flatMap"}
OPTIONAL_SAME = {"filter"}
OPTIONAL_TEST = {"isPresent", "isEmpty", "equals", "hashCode"}
OPTIONAL_EACH = {"ifPresent", "ifPresentOrElse", "orElseGet"}
# Reactor Mono / Flux: a value that arrives later, read like an Optional / Stream (each operator's function runs on it)
REACTIVE_MAP = {"map", "flatMap", "flatMapMany", "flatMapIterable", "concatMap", "flatMapSequential", "mapNotNull",
                "switchMap", "handle"}
REACTIVE_SAME = {"filter", "doOnNext", "doOnSuccess", "doOnEach", "delayUntil", "filterWhen", "takeWhile",
                 "skipWhile", "distinct", "sort"}
REACTIVE_KEEP = {"block", "blockOptional", "blockFirst", "blockLast", "cache", "single", "singleOrEmpty", "next",
                 "last", "take", "takeLast", "skip", "collectList", "collectSortedList", "buffer", "retry",
                 "retryWhen", "timeout", "subscribeOn", "publishOn", "log", "share", "hide", "checkpoint",
                 "contextWrite", "doOnSubscribe", "doOnRequest", "doOnCancel", "doOnTerminate", "doFinally",
                 "doOnError", "onErrorMap", "onErrorContinue", "onErrorStop", "elapsed", "timestamp", "tag", "name",
                 "metrics", "delayElement", "delayElements", "asFlux", "flux", "mono", "toFuture", "toStream",
                 "toIterable", "repeat", "limitRate", "defaultIfEmpty", "switchIfEmpty", "onErrorReturn",
                 "onErrorResume", "concatWith", "mergeWith", "or", "zipWith", "thenReturn", "then", "thenMany",
                 "materialize", "dematerialize", "cast", "ofType", "index"}
# what comes out is not the value it held (then(..) waits for completion; the argument's value is what is given)
REACTIVE_REPLACE = {"then", "thenMany", "thenReturn"}
REACTIVE_TEST = {"hasElement", "hasElements", "count", "any", "all", "isEmpty"}
REACTIVE_EACH = {"subscribe"}
# static methods: (class, method) -> what the result is
STATIC_KEEP = {
    ("java.util.List", "of"), ("java.util.List", "copyOf"), ("java.util.Set", "of"), ("java.util.Set", "copyOf"),
    ("java.util.Arrays", "asList"), ("java.util.Arrays", "stream"), ("java.util.Arrays", "toString"),
    ("java.util.Arrays", "copyOf"), ("java.util.Arrays", "copyOfRange"),
    ("java.util.Collections", "singletonList"), ("java.util.Collections", "singleton"),
    ("java.util.Collections", "unmodifiableList"), ("java.util.Collections", "unmodifiableSet"),
    ("java.util.Collections", "unmodifiableCollection"), ("java.util.Collections", "unmodifiableMap"),
    ("java.util.Collections", "synchronizedList"), ("java.util.Collections", "synchronizedMap"),
    ("java.util.Map", "copyOf"), ("java.util.Map", "ofEntries"), ("java.util.Map", "entry"),
    ("java.util.stream.Stream", "of"), ("java.util.stream.Stream", "concat"), ("java.util.stream.Stream", "ofNullable"),
    ("java.util.Optional", "of"), ("java.util.Optional", "ofNullable"),
    *((f"reactor.core.publisher.{kind}", name) for kind in ("Mono", "Flux") for name in (
        "just", "justOrEmpty", "fromIterable", "fromStream", "fromArray", "from", "concat", "merge", "zip", "firstWithValue")),
    ("java.util.Objects", "requireNonNull"), ("java.util.Objects", "requireNonNullElse"), ("java.util.Objects", "toString"),
    ("java.lang.String", "copyValueOf"),
    ("org.springframework.util.Base64Utils", "encode"), ("org.springframework.util.Base64Utils", "encodeToString"),
    ("org.springframework.util.Base64Utils", "encodeToUrlSafeString"), ("org.springframework.util.Base64Utils", "encodeToUrlSafe"),
    ("org.springframework.util.Base64Utils", "decode"), ("org.springframework.util.Base64Utils", "decodeFromString"),
    ("org.springframework.util.Base64Utils", "decodeFromUrlSafeString"), ("org.springframework.util.Base64Utils", "decodeUrlSafe"),
    ("org.apache.commons.codec.binary.Base64", "encodeBase64"), ("org.apache.commons.codec.binary.Base64", "encodeBase64String"),
    ("org.apache.commons.codec.binary.Base64", "encodeBase64URLSafe"),
    ("org.apache.commons.codec.binary.Base64", "encodeBase64URLSafeString"),
    ("org.apache.commons.codec.binary.Base64", "encodeBase64Chunked"), ("org.apache.commons.codec.binary.Base64", "decodeBase64"),
}
STATIC_KEEP |= {("org.apache.commons.lang3.StringUtils", name) for name in (
    "defaultString", "defaultIfBlank", "defaultIfEmpty", "firstNonBlank", "firstNonEmpty", "trim", "trimToNull",
    "trimToEmpty", "strip", "stripToNull", "stripToEmpty", "lowerCase", "upperCase", "capitalize", "uncapitalize",
    "normalizeSpace", "deleteWhitespace")} | {("org.springframework.util.StringUtils", name) for name in (
    "trimWhitespace", "trimAllWhitespace", "capitalize", "uncapitalize")}
STATIC_TEST = {("java.util.Objects", name) for name in ("equals", "isNull", "nonNull", "hash", "hashCode", "deepEquals",
                                                        "compare", "checkIndex")} | {
    ("java.util.Collections", "emptyList"), ("java.util.Collections", "emptyMap"), ("java.util.Collections", "emptySet"),
    ("java.util.stream.Stream", "empty"), ("java.util.Optional", "empty"), ("reactor.core.publisher.Mono", "empty"),
    ("reactor.core.publisher.Flux", "empty"), ("reactor.core.publisher.Mono", "error"),
    ("reactor.core.publisher.Flux", "error"), ("reactor.core.publisher.Mono", "never")}
# string checks of Apache Commons Lang and Spring: a boolean or a count, not the value
STATIC_TEST |= {("org.apache.commons.lang3.StringUtils", name) for name in (
    "isEmpty", "isNotEmpty", "isBlank", "isNotBlank", "isAnyEmpty", "isNoneEmpty", "isAllEmpty", "isAnyBlank",
    "isNoneBlank", "isAllBlank", "equals", "equalsIgnoreCase", "equalsAny", "equalsAnyIgnoreCase", "compare",
    "compareIgnoreCase", "contains", "containsIgnoreCase", "containsAny", "containsNone", "containsOnly",
    "containsWhitespace", "startsWith", "startsWithIgnoreCase", "endsWith", "endsWithIgnoreCase", "isNumeric",
    "isAlpha", "isAlphanumeric", "isWhitespace", "isAllLowerCase", "isAllUpperCase", "length", "indexOf",
    "countMatches")} | {("org.springframework.util.StringUtils", name) for name in (
    "hasText", "hasLength", "isEmpty", "containsWhitespace", "startsWithIgnoreCase", "endsWithIgnoreCase",
    "substringMatch", "countOccurrencesOf")} | {("org.springframework.util.ObjectUtils", name) for name in (
    "isEmpty", "nullSafeEquals", "nullSafeHashCode")}
STATIC_CODERS = {("java.util.Base64", name) for name in ("getEncoder", "getUrlEncoder", "getMimeEncoder", "getDecoder",
                                                          "getUrlDecoder", "getMimeDecoder")}
MAP_OF = {("java.util.Map", "of"), ("java.util.Collections", "singletonMap")}
# Jackson: the JSON text holds every member of the object; a tree / converted object holds them under the same names
JSON_TEXT = {"writeValueAsString", "writeValueAsBytes"}
JSON_SAME = {"valueToTree", "convertValue"}
B64_KEEP = {"encode", "encodeToString", "decode", "wrap", "withoutPadding"}


def base(type_text: str | None) -> str:
    """List<String> -> List, String[] -> String[] (arrays keep their marker), Map.Entry<K, V> -> Map.Entry."""
    return re.sub(r"<.*$", "", (type_text or "").strip(), flags=re.S).strip()


def type_arguments(type_text: str | None) -> list[str]:
    """Map<String, List<Integer>> -> ["String", "List<Integer>"]; no generics -> []."""
    text = (type_text or "").strip()
    start = text.find("<")
    if start < 0 or not text.endswith(">"):
        return []
    parts, depth, current = [], 0, ""
    for char in text[start + 1:-1]:
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    parts.append(current.strip())
    return [part.removeprefix("? extends ").removeprefix("? super ") for part in parts if part and part != "?"]


def element_type(type_text: str | None) -> str | None:
    """What a collection / stream / optional / iterator holds, when its declaration says so (String[] -> String)."""
    if type_text and type_text.strip().endswith("[]"):
        return type_text.strip()[:-2]
    found = type_arguments(type_text)
    return found[-1] if found else None


def qualified(owner, type_text: str | None, in_scan) -> str | None:
    """The qualified name of a type written in `owner`, when it is one of the modelled library types (not a class of
    the scan that happens to share a simple name)."""
    name = base(type_text)
    if not name or name.endswith("[]"):
        return None
    if in_scan(owner, name):
        return None
    head, _, rest = name.partition(".")
    if name in owner.imports:
        full = owner.imports[name]
    elif rest and head in owner.imports:                  # Map.Entry, Base64.Encoder
        full = owner.imports[head] + "." + rest
    elif "." in name and (name in _TYPES or name in STATICS):
        full = name
    elif name in _JAVA_LANG or head in _JAVA_LANG:
        full = "java.lang." + name
    else:
        full = next((f"{package}.{name}" for package in owner.wildcard_imports
                     if f"{package}.{name}" in _TYPES or f"{package}.{name}" in STATICS), None)
    if full == "java.lang.Objects":
        full = "java.util.Objects"
    return full if full and (full in _TYPES or full in STATICS) else None


def kind_of(full: str | None) -> str | None:
    return _TYPES.get(full or "")
