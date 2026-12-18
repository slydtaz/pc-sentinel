"""Tarefas em background com log, cancelamento e callback."""
from __future__ import annotations

import threading
import traceback
from typing import Callable


class Task:
    def __init__(self, name: str, fn: Callable[["Task"], object], on_log: Callable[[str], None] | None = None,
                 on_done: Callable[["Task"], None] | None = None):
        self.name = name
        self.fn = fn
        self.on_log = on_log
        self.on_done = on_done
        self.on_cancel: Callable[[], None] | None = None
        self.logs: list[str] = []
        self.result = None
        self.error: BaseException | None = None
        self.running = False
        self.finished = False
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def log(self, msg: str) -> None:
        text = str(msg)
        with self._lock:
            self.logs.append(text)
        if self.on_log is not None:
            try:
                self.on_log(text)
            except Exception:
                pass

    def start(self) -> "Task":
        self._thread = threading.Thread(target=self._run, name=f"task-{self.name}", daemon=True)
        self._thread.start()
        return self

    def cancel(self) -> None:
        self._cancel.set()
        if self.on_cancel is not None:
            try:
                self.on_cancel()
            except Exception:
                pass

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def _run(self) -> None:
        self.running = True
        try:
            self.result = self.fn(self)
        except BaseException as e:  # noqa: BLE001 - queremos capturar tudo para reportar na UI
            self.error = e
            self.log(f"Erro: {e}")
            try:
                from .log import setup_logging
                setup_logging().error("Falha na tarefa %s: %s\n%s", self.name, e, traceback.format_exc())
            except Exception:
                pass
        finally:
            self.running = False
            self.finished = True
            if self.on_done is not None:
                try:
                    self.on_done(self)
                except Exception:
                    pass
