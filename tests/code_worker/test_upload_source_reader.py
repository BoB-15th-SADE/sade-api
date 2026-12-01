"""Code uploaded as a zip is read with the same selection and limits as a repository, and an unsafe entry is skipped."""
import hashlib
import io
import stat
import zipfile

from sade_code_worker.analysis.sensitive.validation import covered
from sade_code_worker.upload_source_reader import UploadSourceReader


def _zip(tmp_path, entries: dict[str, bytes], links: tuple[str, ...] = ()):
    path = tmp_path / "code.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
        for name in links:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "/etc/passwd")
    return path


def test_an_uploaded_zip_is_read_like_a_repository_without_its_top_folder(tmp_path):
    path = _zip(tmp_path, {"shop/src/main/java/A.java": b"class A {}\n", "shop/target/A.class": b"x",
                           "shop/README.md": b"# shop\n"})
    snapshot = UploadSourceReader(path).read("upload/shop")
    assert snapshot.files == {"src/main/java/A.java": "class A {}\n"}
    assert snapshot.commit is None and snapshot.repo == "upload/shop"
    assert snapshot.fetch == {"method": "upload", "identified": 1, "read": 1, "unread": 0, "unread_examples": []}
    # the same blob SHA Git gives the file
    assert snapshot.blob_shas["src/main/java/A.java"] == hashlib.sha1(b"blob 11\0class A {}\n").hexdigest()
    # The sensitive analysis refuses a null commit unless an issue says why it is unknown.
    assert covered({"issues": snapshot.issues}, "/repo/commit")


def test_a_zip_whose_code_starts_at_src_keeps_src(tmp_path):
    path = _zip(tmp_path, {"src/main/java/A.java": b"class A {}\n", "src/main/resources/application.yml": b"a: 1\n"})
    assert sorted(UploadSourceReader(path).read("upload/x").files) == ["src/main/java/A.java", "src/main/resources/application.yml"]


def test_unsafe_and_linked_entries_are_skipped(tmp_path):
    path = _zip(tmp_path, {"src/main/java/A.java": b"class A {}\n", "../escape.java": b"x", "/abs/B.java": b"x",
                           "C:/win/C.java": b"x"}, links=("src/main/java/Link.java",))
    snapshot = UploadSourceReader(path).read("upload/x")
    # zipfile itself may tidy some names on write; whatever it keeps, nothing outside the folder or linked is read
    assert list(snapshot.files) == ["src/main/java/A.java"]
    skipped = [issue["detail"] for issue in snapshot.issues if issue["code"] == "UNREADABLE_SOURCE"]
    assert any("Link.java" in detail for detail in skipped) and any("escape" in detail for detail in skipped)


def test_files_past_the_limit_are_reported_and_a_large_entry_is_not_read_whole(tmp_path):
    path = _zip(tmp_path, {f"src/main/java/C{i}.java": b"class C {}\n" for i in range(4)}
                | {"src/main/java/Big.java": b"x" * 5000})
    snapshot = UploadSourceReader(path, max_files=10, max_bytes=100).read("upload/x")
    assert "src/main/java/Big.java" not in snapshot.files
    assert snapshot.fetch["unread"] >= 1 and "src/main/java/Big.java" in snapshot.fetch["unread_examples"]
    limited = UploadSourceReader(path, max_files=2).read("upload/x")
    assert len(limited.files) == 2 and limited.fetch["unread"] == 3


def test_the_reader_has_no_commit_history_to_offer():
    # The scan asks for owners and change times only from a reader that can list file commits.
    reader = UploadSourceReader(io.BytesIO() and "missing.zip")
    assert not hasattr(reader, "list_file_commits")
