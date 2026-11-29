"""Compare source-declared Nest request selectors without changing method/path asset identity."""


def version_key(api):
    versions = api["code"].get("request_versions", [])
    if len(versions) != 1:
        return None
    selector = versions[0]
    if selector["state"] not in {"exact", "neutral"} or not selector.get("header"):
        return None
    return (selector["kind"], selector["header"].lower(), selector.get("key"),
            selector["state"], selector.get("value"))


def distinct_versions(apis):
    keys = [version_key(api) for api in apis]
    return (all(keys) and len({key[:3] for key in keys}) == 1 and len(set(keys)) == len(keys))
