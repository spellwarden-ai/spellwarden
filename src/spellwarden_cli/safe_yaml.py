"""The bounded YAML loader (spec 6.3) for the two files the scanned revision
supplies (`.spellwarden/config.yml`, `.spellwarden/baseline.yml`). It walks the
parser's event stream first and refuses, before any Python object is built:
an oversized file, anchors and aliases, the merge key, explicit tags, deep
nesting, huge collections and long scalars. Only then does `SafeLoader` build
the value."""
from __future__ import annotations

import yaml

from spellwarden_scan.text import replace_lone_surrogates_in_json

CONFIG_MAX = 64 * 1024
BASELINE_MAX = 2**20
MAX_DEPTH = 8
MAX_ENTRIES = 10_000
MAX_SCALAR = 4096

_COLLECTION_STARTS = (yaml.MappingStartEvent, yaml.SequenceStartEvent)
_COLLECTION_ENDS = (yaml.MappingEndEvent, yaml.SequenceEndEvent)


class YamlRefused(ValueError):
    """`rule` names what was refused (spec 6.3) and `line` (1.47.0) the line it is on, counted from 1, None when the reader gives
    none. The message can quote the file; these two never do."""

    def __init__(self, name: str, rule: str, detail: str = "", *, line: int | None = None) -> None:
        super().__init__(f"{name}: refused ({rule}){': ' + detail if detail else ''}")
        self.rule = rule
        self.line = line


def loads(data: bytes, *, max_bytes: int, name: str) -> object:
    if len(data) > max_bytes:
        raise YamlRefused(name, "too_large", f"more than {max_bytes} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise YamlRefused(name, "not_yaml", "not UTF-8") from exc
    try:
        _check_events(text, name)
        # 1.18.0: a lone surrogate from a double-quoted escape becomes U+FFFD (a pair is joined), so no setting or baseline
        # value can reach a report, an upload or a written file holding one
        loaded = yaml.load(text, Loader=yaml.SafeLoader)  # noqa: S506 - every refusal above has been checked
        return replace_lone_surrogates_in_json(loaded)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise YamlRefused(name, "not_yaml", str(exc).splitlines()[0] if str(exc) else "",
                          line=mark.line + 1 if mark is not None else None) from exc


def _check_events(text: str, name: str) -> None:
    # One frame per open collection: [is_mapping, entries, next scalar is a key]
    stack: list[list] = []
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        line = event.start_mark.line + 1
        if isinstance(event, yaml.AliasEvent):
            raise YamlRefused(name, "alias", line=line)
        if isinstance(event, (yaml.ScalarEvent, *_COLLECTION_STARTS)):
            if event.anchor is not None:
                raise YamlRefused(name, "anchor", line=line)
            if _explicit_tag(event):
                raise YamlRefused(name, "tag", str(event.tag), line=line)
            is_key = _count_node(stack, name, line)
            if isinstance(event, yaml.ScalarEvent):
                if len(event.value) > MAX_SCALAR:
                    raise YamlRefused(name, "scalar_too_long", f"more than {MAX_SCALAR} characters", line=line)
                if is_key and event.value == "<<":
                    raise YamlRefused(name, "merge_key", line=line)
            else:
                if len(stack) >= MAX_DEPTH:
                    raise YamlRefused(name, "too_deep", f"nesting deeper than {MAX_DEPTH}", line=line)
                stack.append([isinstance(event, yaml.MappingStartEvent), 0, True])
        elif isinstance(event, _COLLECTION_ENDS):
            stack.pop()


def _explicit_tag(event) -> bool:
    if event.tag is None:
        return False
    if isinstance(event, yaml.ScalarEvent):
        return not (event.implicit[0] or event.implicit[1])
    return not event.implicit


def _count_node(stack: list[list], name: str, line: int) -> bool:
    """Counts the node in its parent collection; True when the node is a mapping key."""
    if not stack:
        return False
    frame = stack[-1]
    is_mapping, _, expecting_key = frame
    if is_mapping:
        frame[2] = not expecting_key
        if not expecting_key:
            return False
    frame[1] += 1
    if frame[1] > MAX_ENTRIES:
        raise YamlRefused(name, "too_many_entries", f"more than {MAX_ENTRIES} entries", line=line)
    return is_mapping


__all__ = ["BASELINE_MAX", "CONFIG_MAX", "MAX_DEPTH", "MAX_ENTRIES", "MAX_SCALAR", "YamlRefused", "loads"]
