"""Security labels.

taintwall uses the classic two-dimensional lattice from information-flow control:

* **Confidentiality** (who may *read* the data): ``public < internal < secret``.
  Data may only flow into a tool argument whose *clearance* dominates its label.
* **Integrity** (who could have *written* the data): ``untrusted < trusted``.
  Untrusted data (web pages, issues, e-mails, third-party tool descriptions) must
  not control *protected* arguments such as a recipient address or a URL.
"""

from __future__ import annotations

from enum import IntEnum


class Conf(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    SECRET = 2

    @classmethod
    def parse(cls, value: str | Conf) -> Conf:
        if isinstance(value, Conf):
            return value
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown confidentiality level {value!r}") from exc

    def __str__(self) -> str:
        return self.name.lower()


class Integ(IntEnum):
    UNTRUSTED = 0
    TRUSTED = 1

    @classmethod
    def parse(cls, value: str | Integ) -> Integ:
        if isinstance(value, Integ):
            return value
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown integrity level {value!r}") from exc

    def __str__(self) -> str:
        return self.name.lower()


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity {value!r}") from exc

    def __str__(self) -> str:
        return self.name.lower()
