import io
import tarfile
import zipfile

import pytest

from pkgsentry import extractor
from pkgsentry.extractor import UnsafeArchiveError, extract
from pkgsentry.scanner import scan_path

from conftest import make_targz, make_zip


def test_zip_slip_is_rejected(tmp_path):
    archive = make_zip(tmp_path / "evil.zip", {"../../outside.txt": "x"})
    with pytest.raises(UnsafeArchiveError, match="traversal"):
        extract(archive, tmp_path / "out")
    assert not (tmp_path / "outside.txt").exists()


def test_absolute_path_in_tar_is_rejected(tmp_path):
    archive = make_targz(tmp_path / "evil.tar.gz", {"/etc/evil.conf": "x"})
    with pytest.raises(UnsafeArchiveError, match="absolute"):
        extract(archive, tmp_path / "out")


def test_windows_drive_path_is_rejected(tmp_path):
    archive = make_zip(tmp_path / "evil.zip", {"C:/Windows/evil.dll": "x"})
    with pytest.raises(UnsafeArchiveError):
        extract(archive, tmp_path / "out")


def test_symlinks_are_skipped_not_followed(tmp_path):
    path = tmp_path / "link.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        link = tarfile.TarInfo("pkg/passwd")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
        data = b"print('ok')\n"
        info = tarfile.TarInfo("pkg/ok.py")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    notes = extract(path, tmp_path / "out")
    assert any("skipped link" in n for n in notes)
    assert not (tmp_path / "out" / "pkg" / "passwd").exists()
    assert (tmp_path / "out" / "pkg" / "ok.py").exists()


def test_zip_symlink_is_skipped(tmp_path):
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("pkg/link")
        info.external_attr = (0o120777 << 16)
        zf.writestr(info, "/etc/passwd")
    notes = extract(path, tmp_path / "out")
    assert any("symlink" in n for n in notes)
    assert not (tmp_path / "out" / "pkg" / "link").exists()


def test_archive_bomb_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(extractor, "MAX_TOTAL_BYTES", 100)
    archive = make_zip(tmp_path / "big.zip", {"a.txt": "x" * 500})
    with pytest.raises(UnsafeArchiveError, match="expands"):
        extract(archive, tmp_path / "out")


def test_too_many_members(tmp_path, monkeypatch):
    monkeypatch.setattr(extractor, "MAX_MEMBERS", 2)
    archive = make_targz(tmp_path / "many.tar.gz", {f"f{i}.txt": "x" for i in range(5)})
    with pytest.raises(UnsafeArchiveError, match="too many"):
        extract(archive, tmp_path / "out")


def test_corrupt_archives(tmp_path):
    bad_zip = tmp_path / "bad.whl"
    bad_zip.write_bytes(b"not a zip")
    bad_tar = tmp_path / "bad.tar.gz"
    bad_tar.write_bytes(b"not a tar")
    with pytest.raises(UnsafeArchiveError):
        extract(bad_zip, tmp_path / "o1")
    with pytest.raises(UnsafeArchiveError):
        extract(bad_tar, tmp_path / "o2")


def test_wheel_scan_reads_metadata(tmp_path):
    archive = make_zip(tmp_path / "tidy_utils-1.0-py3-none-any.whl", {
        "tidy_utils/__init__.py": "VALUE = 1\n",
        "tidy_utils-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: tidy-utils\nVersion: 1.0\n",
    })
    result = scan_path(archive)
    assert result.ecosystem == "pypi" and result.package_name == "tidy-utils"


def test_unsupported_and_missing_targets(tmp_path):
    f = tmp_path / "notes.docx"
    f.write_text("x")
    with pytest.raises(ValueError, match="unsupported"):
        scan_path(f)
    with pytest.raises(FileNotFoundError):
        scan_path(tmp_path / "missing.tar.gz")
