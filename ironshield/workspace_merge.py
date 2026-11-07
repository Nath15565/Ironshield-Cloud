"""Three-way evidence merge; conflicting edits fail rather than discard history."""
import copy
import json


class WorkspaceConflictError(ValueError):
    pass


_ABSENT = object()


def _key(value):
    if isinstance(value, dict):
        for name in ("id", "fingerprint", "volume"):
            if value.get(name):
                return (name, str(value[name]))
        if "kind" in value and "value" in value:
            return (value["kind"], value["value"])
    return json.dumps(value, sort_keys=True)


def merge(base, local, current, location="workspace"):
    if local == base:
        return copy.deepcopy(current) if current is not _ABSENT else _ABSENT
    if current == base or local == current:
        return copy.deepcopy(local) if local is not _ABSENT else _ABSENT
    if all(isinstance(value, dict) for value in (base, local, current)):
        result = {}
        for key in dict.fromkeys([*current, *local, *base]):
            if key == "updated_at":
                result[key] = max(str(local.get(key, "")), str(current.get(key, "")))
                continue
            value = merge(base.get(key, _ABSENT), local.get(key, _ABSENT), current.get(key, _ABSENT), location + "." + key)
            if value is not _ABSENT:
                result[key] = value
        return result
    if all(isinstance(value, list) for value in (base, local, current)):
        maps = [{_key(item): item for item in values} for values in (base, local, current)]
        # Duplicate entries are not safely addressable; refuse ambiguous concurrent edits.
        if any(len(mapping) != len(values) for mapping, values in zip(maps, (base, local, current))):
            raise WorkspaceConflictError(f"Concurrent changes conflict at {location}; reload saved history before retrying.")
        result = []
        for key in dict.fromkeys([*maps[2], *maps[1], *maps[0]]):
            value = merge(*(mapping.get(key, _ABSENT) for mapping in maps), location=location + "[]")
            if value is not _ABSENT:
                result.append(value)
        return result
    raise WorkspaceConflictError(f"Concurrent changes conflict at {location}; reload saved history before retrying.")
