class Cooldown:
    """Suppresses repeats of the same alert key for `seconds`."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self._last = {}

    def ready(self, key, now: float) -> bool:
        last = self._last.get(key)
        if last is not None and now - last < self.seconds:
            return False
        self._last[key] = now
        if len(self._last) > 5000:
            self._last = {k: t for k, t in self._last.items() if now - t < self.seconds}
        return True
