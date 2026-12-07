import logging

from wifi_defender.core.logging_config import REDACTED, configure_logging, redact


def test_redacts_common_secret_shapes():
    for raw in ["password=hunter2", "token: abc123", "api_key = 'xyz'", 'secret "s3"',
                "Authorization: Bearer abc.def.ghi"]:
        out = redact(raw)
        assert REDACTED in out
        for leaked in ("hunter2", "abc123", "xyz", "s3", "abc.def.ghi"):
            assert leaked not in out


def test_non_secret_text_untouched():
    assert redact("ARP conflict on 192.168.1.1") == "ARP conflict on 192.168.1.1"


def test_secret_never_reaches_log_file(tmp_path):
    log_file = configure_logging(tmp_path, "INFO")
    logging.getLogger("t").info("login failed password=supersecret")
    for h in logging.getLogger().handlers:
        h.flush()
    text = log_file.read_text(encoding="utf-8")
    assert "supersecret" not in text and REDACTED in text


def test_configure_is_idempotent(tmp_path):
    configure_logging(tmp_path)
    configure_logging(tmp_path)
    ours = [h for h in logging.getLogger().handlers if getattr(h, "_wifi_defender", False)]
    assert len(ours) == 1
