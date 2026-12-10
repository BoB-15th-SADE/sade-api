"""Request path patterns shared by log analysis and Inventory classification."""
import re


# Paths scanners try on every site: dot files (/.env, /.git/config), path traversal, server-side script and backup
# extensions, WordPress, phpMyAdmin, CGI and appliance admin pages.
PROBE_PATH = re.compile(
    r"(^|/)\.[^/]|\.\.|\.(php\d?|asp|aspx|jsp|cgi|pl|bak|old|orig|sql|zip|tar|gz|tgz|rar|7z|ini|conf|cfg|swp|log)$"
    r"|(^|/)(wp-[^/]*|wordpress|phpmyadmin|pma|cgi-bin|xmlrpc|boaform|hnap1|server-status|solr|console)(/|$)",
    re.IGNORECASE)


# Files a web server hands out as they are: not APIs (the frontend's images, styles and scripts).
STATIC_PATH = re.compile(
    r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|txt)$",
    re.IGNORECASE)


# A file served per record (/invoices/{id}.pdf) or under /api/ (/api/export/users.txt) is a download API: it can
# carry personal data, so it stays.
API_SEGMENT = re.compile(r"(^|/)api(/|$)", re.IGNORECASE)


def is_static(api: dict) -> bool:
    """A static file served as it is (STATIC_PATH, GET or HEAD): not an API. Not when the path has {id} or /api/."""
    template = api["sade.path_template"]
    if "{" in template or API_SEGMENT.search(template):
        return False
    return api["http.request.method"] in ("GET", "HEAD") and bool(STATIC_PATH.search(template))


# Answers a scanner's probe gets from a site without that file. Any other answer (2xx, a redirect such as a JSP
# login's POST → 302, 401 or 403 of a page behind a login, 5xx) means something is there.
PROBE_MISSES = {400, 404, 405}


def is_probe(api: dict) -> bool:
    """A scanner's probe, not an API: a probe path (PROBE_PATH) that only ever got 400, 404 or 405. Probes that got
    any other answer (a 200 on /.env, a 302 or 401 on /login.jsp, a 500 on /wp-login.php) stay. Without status
    codes it stays."""
    statuses = [int(s) for s in api["sade.status_counts"] if s.isdigit()]
    if not statuses or len(statuses) != len(api["sade.status_counts"]) or any(s not in PROBE_MISSES for s in statuses):
        return False
    return bool(PROBE_PATH.search(api["sade.path_template"]))
