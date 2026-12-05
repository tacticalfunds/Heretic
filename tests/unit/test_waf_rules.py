"""WAF decision function: blocks attacks, lets ordinary requests through."""
import pytest

from firewall.waf.proxy import Rules, inspect, normalise_path

RULES = Rules.load("firewall/waf/rules.yaml")
H = [("Host", "203.0.113.1"), ("User-Agent", "test")]


def check(target, method="GET", headers=H, body=b""):
    return inspect(method, target, headers, body, RULES)


@pytest.mark.parametrize("target", [
    "/", "/health", "/index.html?page=2&sort=asc",
    "/search?q=please+select+a+size",           # the word "select" alone is fine
    "/search?q=union+station+opening+hours",     # and "union"
    "/search?q=it's+fine",                       # an apostrophe alone is fine
    "/static/app.js?v=1.2.3",
])
def test_ordinary_requests_pass(target):
    assert check(target).allowed


def test_ordinary_form_post_passes():
    assert check("/contact", "POST", H + [("Content-Length", "11")], b"msg=hello+world").allowed


@pytest.mark.parametrize("target,rule", [
    ("/../../etc/passwd", "W-TRAV-1"),
    ("/static/..%2f..%2fetc%2fpasswd", "W-TRAV-1"),
    ("/static/%2e%2e/%2e%2e/secret", "W-TRAV-1"),
    ("/static/%252e%252e/%252e%252e/secret", "W-TRAV-1"),    # double encoded
    ("/static/..\\..\\win.ini", "W-TRAV-1"),
    ("/item?id=1'+OR+'1'='1", "W-SQLI-1"),
    ("/item?id=1+UNION+SELECT+username,password+FROM+users", "W-SQLI-2"),
    ("/item?id=1+UnIoN/**/SeLeCt+1", "W-SQLI-2"),
    ("/item?id=1';+DROP+TABLE+users--", "W-SQLI-3"),
    ("/login?user=admin'--", "W-SQLI-4"),
    ("/item?id=1+AND+sleep(5)", "W-SQLI-5"),
    ("/search?q=<script>alert(1)</script>", "W-XSS-1"),
    ("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "W-XSS-1"),
    ("/search?q=<img+src=x+onerror=alert(1)>", "W-XSS-2"),
    ("/go?to=javascript:alert(1)", "W-XSS-3"),
])
def test_attacks_in_url_are_blocked(target, rule):
    v = check(target)
    assert not v.allowed and v.rule == rule, v


def test_attack_in_body_is_blocked():
    v = check("/contact", "POST", H + [("Content-Length", "40")], b"msg=%3Cscript%3Ealert(1)%3C/script%3E")
    assert not v.allowed and v.rule == "W-XSS-1" and "body" in v.detail


@pytest.mark.parametrize("target", ["/admin", "/ADMIN/", "//admin", "/./admin", "/x/../admin",
                                    "/%61dmin", "/admin/users", "/.git/config", "/.env"])
def test_blocked_paths_after_normalisation(target):
    v = check(target)
    assert not v.allowed and v.rule in ("W-PATH", "W-TRAV-1"), v


@pytest.mark.parametrize("method", ["TRACE", "PUT", "DELETE", "OPTIONS", "CONNECT", "PROPFIND"])
def test_unusual_methods_refused(method):
    v = check("/", method)
    assert not v.allowed and v.rule == "W-METHOD"


def test_request_smuggling_shapes_refused():
    te = check("/", "POST", H + [("Transfer-Encoding", "chunked")])
    assert not te.allowed and te.rule == "W-SMUGGLE-TE"
    cl2 = check("/", "POST", H + [("Content-Length", "5"), ("Content-Length", "6")])
    assert not cl2.allowed and cl2.rule == "W-SMUGGLE-CL"
    nohost = check("/", headers=[("User-Agent", "x")])
    assert not nohost.allowed and nohost.rule == "W-HOST"
    two_hosts = check("/", headers=H + [("Host", "evil")])
    assert not two_hosts.allowed and two_hosts.rule == "W-HOST"


def test_bad_header_names_and_nul_refused():
    assert check("/", headers=H + [("Bad Header", "x")]).rule == "W-HDR-NAME"
    assert check("/file%00.txt").rule == "W-NUL"


def test_too_many_headers_refused():
    many = H + [(f"X-H{i}", "v") for i in range(60)]
    assert check("/", headers=many).rule == "W-HDR-COUNT"


def test_absolute_form_target_refused():
    assert check("http://evil.example/").rule == "W-TARGET"


def test_normalise_path():
    assert normalise_path("//a/./b/../C") == "/a/c"
    assert normalise_path("\\admin") == "/admin"
    assert normalise_path("/../../x") == "/x"
