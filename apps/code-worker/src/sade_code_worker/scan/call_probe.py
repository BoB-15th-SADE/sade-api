"""What happened to each call the API traversal met, for measuring call resolution (devtools/call_coverage.py).

The traversals (Spring analyzer, Node flows) report every call site they decide on. Nothing is reported unless a
probe is set, so scans are unchanged. Outcomes:

  followed      the target is a function / method in source and the traversal went into it
  several       several targets the call may mean (implementations, providers, overloads): every one followed
  sink          an HTTP or database call
  generated     a Lombok / record accessor or a MapStruct mapper: written at build time, no source to follow
  library       the receiver is a library type (not in source); not followed by design
  type_unknown  the receiver's type is not known: own code or a library cannot be told
  not_found     the receiver is a class in source but no method of that name was found on it
  ambiguous     several targets (overloads, implementations, providers) and none chosen
  unresolved    own code whose target is not known
"""

PROBE = None   # callable(language, outcome, file, line, text) while measuring


def note(language: str, outcome: str, file: str, line: int, text: str = "") -> None:
    if PROBE is not None:
        PROBE(language, outcome, file, line, text)
