import pytest

pytest.importorskip("PyQt6")
pytestmark = pytest.mark.gui

from PyQt6.QtWidgets import QLabel  # noqa: E402

from wifi_defender.app import bootstrap  # noqa: E402
from wifi_defender.ui.main_window import SCREENS, VISIBILITY_NOTICE, MainWindow  # noqa: E402


@pytest.fixture
def window(qtbot):
    w = MainWindow(bootstrap(), adapters_provider=lambda: [])
    qtbot.addWidget(w)
    w.show()
    return w


def labels(w):
    return " ".join(lbl.text() for lbl in w.findChildren(QLabel))


def test_all_plan_screens_present_and_functional(window):
    titles = [window.nav.item(i).text() for i in range(window.nav.count())]
    assert titles == SCREENS and len(titles) == 11                       # plan section 8.1
    assert "Not implemented" not in labels(window)                       # no placeholder screens remain


def test_navigation_switches_pages(window):
    window.nav.setCurrentRow(3)
    assert window.stack.currentIndex() == 3


def test_dashboard_is_honest_about_state(window):
    t = labels(window)
    assert VISIBILITY_NOTICE in t                                          # FR-038
    assert "Monitoring: STOPPED" in t                                      # does not pretend capture is running
    assert "none configured" in t                                          # no router claimed
    assert "not active" in t                                               # no model claimed


def test_close_stops_everything_and_releases_db(window):
    window.close()
    import sqlite3
    with pytest.raises(sqlite3.ProgrammingError):
        window.ctx.database.query("SELECT 1")
