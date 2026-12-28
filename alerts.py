"""Automation: alert rules. Alerts only notify; they never act on another computer."""
import time

DEFAULTS = {"enabled": True, "cpu": 90, "ram": 90, "disk": 90, "offline": True}


class Alerts:
    def __init__(self, cooldown=300, clock=time.monotonic):
        self.cooldown, self.clock, self.last = cooldown, clock, {}

    def check(self, computer, metrics, rules):
        """Return messages for thresholds that are crossed and not recently reported."""
        messages, now = [], self.clock()
        if not rules.get("enabled", True):
            return messages
        for key in ("cpu", "ram", "disk"):
            value = metrics.get(key)
            if value is None or value < rules.get(key, DEFAULTS[key]):
                continue
            if now - self.last.get((computer, key), float("-inf")) >= self.cooldown:
                self.last[(computer, key)] = now
                messages.append(f"{computer}: {key.upper()} is at {value:.0f}%")
        return messages
