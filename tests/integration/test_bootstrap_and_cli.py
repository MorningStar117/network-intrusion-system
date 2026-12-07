from wifi_defender.app import bootstrap
from wifi_defender.main import main
from wifi_defender.storage.database import load_migrations


def test_bootstrap_creates_everything(isolated_home):
    ctx = bootstrap()
    assert ctx.schema_version == len(load_migrations())
    assert ctx.log_file.exists()
    assert (isolated_home / "wifi_defender.db").exists()
    assert ctx.warnings == []
    ctx.close()


def test_bootstrap_surfaces_bad_settings_as_warning(isolated_home):
    isolated_home.mkdir(parents=True, exist_ok=True)
    (isolated_home / "settings.json").write_text("garbage")
    ctx = bootstrap()
    assert any("defaults restored" in w for w in ctx.warnings)
    ctx.close()


def test_restart_preserves_database(isolated_home):
    ctx = bootstrap()
    ctx.database.execute("INSERT INTO settings(setting_key, value, updated_at) "
                         "VALUES ('k','v','t')")
    ctx.close()
    ctx2 = bootstrap()
    assert ctx2.database.query("SELECT value FROM settings WHERE setting_key='k'")[0][0] == "v"
    ctx2.close()


def test_cli_version(capsys):
    assert main(["--version"]) == 0
    assert "Wi-Fi Defender" in capsys.readouterr().out


def test_cli_check(capsys):
    assert main(["--check"]) == 0
    assert capsys.readouterr().out.startswith(f"OK  schema v{len(load_migrations())}")


def test_cli_check_fails_cleanly_on_newer_db(isolated_home, capsys):
    ctx = bootstrap()
    ctx.database.execute("INSERT INTO schema_migrations VALUES (99,'future','x','t')")
    ctx.close()
    assert main(["--check"]) == 2
    assert "newer" in capsys.readouterr().err
