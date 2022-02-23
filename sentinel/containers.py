"""Container identity resolution used by rules, the API, and the dashboard."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from sentinel.errors import RuleValidationError

CONTAINER_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
_CONTAINER_ID_RE = re.compile(CONTAINER_ID_PATTERN)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")


def validate_container_id(value: str) -> str:
    """Return the id unchanged when valid, otherwise raise RuleValidationError."""
    if not _CONTAINER_ID_RE.match(value):
        raise RuleValidationError(
            "container id must start with an alphanumeric character and contain only "
            "letters, digits, dot, dash, or underscore",
            details={"container_id": value},
        )
    return value


@dataclass(frozen=True)
class ContainerInfo:
    """A runtime container that the rule engine can group alerts by."""

    id: str
    name: str
    image: str = ""
    labels: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_container_id(self.id)
        if not self.name or len(self.name) > 128:
            raise RuleValidationError(
                "container name must be between 1 and 128 characters",
                details={"container_id": self.id},
            )
        if len(self.image) > 256:
            raise RuleValidationError(
                "container image must be at most 256 characters",
                details={"container_id": self.id},
            )

    def to_record(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "image": self.image,
            "labels": dict(self.labels),
        }

    @classmethod
    def from_record(cls, record: Mapping[str, object]) -> ContainerInfo:
        labels = record.get("labels") or {}
        if not isinstance(labels, Mapping):
            raise RuleValidationError("container labels must be a mapping")
        return cls(
            id=str(record["id"]),
            name=str(record["name"]),
            image=str(record.get("image") or ""),
            labels={str(key): str(value) for key, value in labels.items()},
        )


class ContainerRegistry:
    """In-memory lookup from container id to its human-friendly metadata."""

    def __init__(self, initial: Iterable[ContainerInfo] | None = None) -> None:
        self._by_id: dict[str, ContainerInfo] = {}
        for info in initial or ():
            self.register(info)

    def register(self, info: ContainerInfo) -> ContainerInfo:
        self._by_id[info.id] = info
        return info

    def remove(self, container_id: str) -> bool:
        return self._by_id.pop(container_id, None) is not None

    def replace(self, infos: Iterable[ContainerInfo]) -> None:
        """Swap the registry contents atomically for a monitor refresh."""
        self._by_id = {info.id: info for info in infos}

    def resolve(self, container_id: str | None) -> ContainerInfo | None:
        if not container_id:
            return None
        return self._by_id.get(container_id)

    def get(self, container_id: str) -> ContainerInfo | None:
        return self._by_id.get(container_id)

    def all(self) -> list[ContainerInfo]:
        return sorted(self._by_id.values(), key=lambda item: item.name.lower())

    def __len__(self) -> int:
        return len(self._by_id)

    @classmethod
    def from_records(cls, records: Iterable[Mapping[str, object]]) -> ContainerRegistry:
        return cls(ContainerInfo.from_record(record) for record in records)
