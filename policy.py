"""Policy is separate from TCP transport and cryptographic mechanisms."""

import re


def minutes(clock):
    if not isinstance(clock, str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", clock):
        raise ValueError("Giờ phải có dạng HH:MM từ 00:00 đến 23:59.")
    hour, minute = map(int, clock.split(":"))
    return hour * 60 + minute


def evaluate(role, action, clock, member):
    checks = {"membership": member, "subject_role": role == "Publisher",
              "action": action == "multicast", "time": 8 * 60 <= minutes(clock) <= 18 * 60}
    return {"allowed": all(checks.values()), "role": role, "action": action, "time": clock, "checks": checks}
