"""Run blocking work off the GUI thread and deliver the result back on it."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PyQt6 import sip
from PyQt6.QtCore import QObject, QRunnable, QThreadPool, pyqtSignal

_alive: set[_Task] = set()   # keep tasks referenced until they finish


class _Signals(QObject):
    done = pyqtSignal(object, object)  # type: ignore[call-arg]  # (result, exception)


class _Task(QRunnable):
    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self.fn = fn
        self.signals = _Signals()
        self.setAutoDelete(False)

    def run(self) -> None:
        try:
            result, error = self.fn(), None
        except Exception as exc:          # delivered to the GUI thread, never swallowed
            result, error = None, exc
        self.signals.done.emit(result, error)


def run_in_background(fn: Callable[[], Any], on_done: Callable[[Any, Exception | None], None]
                      ) -> None:
    """`on_done` must be a bound method of a QObject so Qt delivers it on the GUI thread."""
    task = _Task(fn)
    _alive.add(task)

    owner = getattr(on_done, "__self__", None)

    def finished(result: Any, error: Exception | None) -> None:
        _alive.discard(task)
        if isinstance(owner, QObject) and sip.isdeleted(owner):
            return        # the widget was closed while the task ran: nothing left to update
        on_done(result, error)

    task.signals.done.connect(finished)
    QThreadPool.globalInstance().start(task)
