import pytest

from sade_common import make_path_key


@pytest.mark.parametrize(
    ("path", "kind", "key"),
    [
        ("/reports/2024", "declared", "/reports/2024"),
        ("/reports/2024", "observed", "/reports/{}"),
        ("/reports/{year}", "declared", "/reports/{}"),
        ("/reports/{year}", "observed", "/reports/{}"),
        ("/orders/{id}?expand=items", "declared", "/orders/{}"),
        ("/users/3fa85f64-5717-4562-b3fc-2c963f66afa6/cards", "observed", "/users/{}/cards"),
        ("/users/3fa85f64-5717-4562-b3fc-2c963f66afa6/cards", "declared", "/users/3fa85f64-5717-4562-b3fc-2c963f66afa6/cards"),
        ("/users/me", "observed", "/users/me"),
        # the trailing slash is dropped, the root stays; case is kept
        ("/v2/Items/", "observed", "/v2/Items"),
        ("/api/orders/", "declared", "/api/orders"),
        ("/api/orders/?page=2", "declared", "/api/orders"),
        ("/orders/{id}/", "declared", "/orders/{}"),
        ("/orders/42/", "observed", "/orders/{}"),
        ("/", "declared", "/"),
        ("/", "observed", "/"),
        # hex of 16+ characters (e.g. Mongo ObjectId 24, sha1 40)
        ("/orders/507f1f77bcf86cd799439011", "observed", "/orders/{}"),
        ("/blobs/da39a3ee5e6b4b0d3255bfef95601890afd80709", "observed", "/blobs/{}"),
        ("/hex/0123456789abcde", "observed", "/hex/0123456789abcde"),  # 15 hex: too short
        ("/hex/deadbeefdeadbeef", "observed", "/hex/{}"),  # 16 hex, no digit needed
        # 24+ character token with a digit
        ("/tokens/abcDEF_ghiJKL-mnoPQR_stu1", "observed", "/tokens/{}"),
        ("/tokens/abcDEF_ghiJKL-mnoPQR_stuv", "observed", "/tokens/abcDEF_ghiJKL-mnoPQR_stuv"),  # no digit
        ("/tokens/abcDEF_ghiJKL-mnoPQR_s1", "observed", "/tokens/abcDEF_ghiJKL-mnoPQR_s1"),  # 23 chars
        ("/v2/items", "observed", "/v2/items"),
        # declared keeps fixed segments whatever they look like
        ("/orders/507f1f77bcf86cd799439011", "declared", "/orders/507f1f77bcf86cd799439011"),
        ("/tokens/abcDEF_ghiJKL-mnoPQR_stu1", "declared", "/tokens/abcDEF_ghiJKL-mnoPQR_stu1"),
        ("/files/{name}.{ext}", "declared", "/files/{}.{}"),
        ("/items/{id:[0-9]+}", "declared", "/items/{}"),
        (r"/items/{id:\d{3}}", "declared", "/items/{}"),
        ("", "declared", ""),
    ],
)
def test_make_path_key(path, kind, key):
    assert make_path_key(path, kind) == key


def test_unknown_kind_is_rejected():
    with pytest.raises(ValueError):
        make_path_key("/a", "log")


@pytest.mark.parametrize("segment", ["0PUK6V6EV0", "OLJCESPC7Z", "ORD-20261109-0001", "usr12345", "2026-11-09",
                                     "10.0.0.5", "kim@example.com"])
def test_short_values_in_log_paths_are_values(segment):
    # 11-09: one API per product, order or user before
    assert make_path_key(f"/x/{segment}", "observed") == "/x/{}"
    assert make_path_key(f"/x/{segment}", "declared") == f"/x/{segment}"


@pytest.mark.parametrize("segment", ["v2", "oauth2", "iso8601", "x86_64", "products2024", "HEALTHZ", "v1.2.3", "GetProduct"])
def test_words_with_a_few_digits_stay(segment):
    assert make_path_key(f"/x/{segment}", "observed") == f"/x/{segment}"
