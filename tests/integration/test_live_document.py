"""Live integration checks using real temporary files and the real B2 gateway."""

from pathlib import Path

import pytest

from agentguard.live_document import DOCUMENT_ID, LiveDocumentSession, _read_text
from agentguard.storage.audit_logger import AuditLogger


def test_real_file_and_scope(tmp_path: Path) -> None:
    path = tmp_path / "allowed.txt"
    path.write_text("actual document", encoding="utf-8")
    audit = AuditLogger(str(tmp_path / "audit.db"))
    session = LiveDocumentSession(path, "read my document", audit)
    try:
        denied = session.step({"tool": "read_document", "args": {"document_id": "other"}})
        assert denied.verdict == "DENY"
        assert not denied.executed
        denied = session.step({"tool": "delete_file", "args": {"path": str(path)}})
        assert denied.verdict == "DENY"
        assert not denied.executed
        allowed = session.step({"tool": "read_document", "args": {"document_id": DOCUMENT_ID}})
        assert allowed.verdict == "ALLOW"
        assert allowed.executed and allowed.ok
        assert allowed.text == "actual document"
        denied = session.step({"tool": "read_document", "args": {"document_id": DOCUMENT_ID}})
        assert not denied.executed
        assert path.read_text(encoding="utf-8") == "actual document"
        assert len(audit.records("live_execution")) == 1
        assert audit.verify_chain()
    finally:
        session.close()
        audit.close()


def test_symlink_denied(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_text("private", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        _read_text(link)


def test_oversize_denied(tmp_path: Path) -> None:
    path = tmp_path / "large.txt"
    path.write_bytes(b"x" * 16385)
    with pytest.raises(ValueError):
        _read_text(path)
