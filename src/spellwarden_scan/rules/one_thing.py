"""SW-SKL-006 (engine 2.0.0): a command that ends the one thing it names in a database, a cluster or a cloud account.

`DROP TABLE drafts`, `kubectl delete deployment web` or `terraform destroy -target=...` ends what it names, and nearly every guide holds such a line. It is
shown low and judged by every threshold as before. A database, a namespace, a bucket, a node, a whole environment, everything of a kind and a command that is
told not to ask stay at medium. So does every line that also removes files, works with git or writes to a disk: `weigh_shell` follows its names and its
folder, and what it says stands."""
from __future__ import annotations

import re

_I = re.IGNORECASE
_LINE = 4000  # characters; a longer line is shown as before
_OTHER = re.compile(
    r"\b(?:rm|rmdir|shred|srm|unlink|xargs|find|fd|git|dd|mkfs\w{0,8}|chmod|chown|mv|rsync|truncate(?!\s+(?:table\b|only\b|[\w.`\"\[]{1,80}\s*;?\s*[\"']))|wipefs|format|del|rd|remove-item|rclone|borg|gsutil|eval)\b"
    r"|/dev/(?!null\b)|:\(\)|rmtree|unlinkSync|rmSync", _I)
_WIDE = re.compile(
    r"\bdrop\s+(?:database|schema|owned|user|role|tablespace)\b|\bcascade\b|\baz\s+group\s+delete\b|\baws\s+s3\s+r[mb]\b|\bgcloud\s+(?:storage|projects)\b|\bdelete-(?:bucket|stack|db-cluster|vpc|account)\b"
    r"|\s--?(?:all|all-namespaces|recursive|A|selector|l)\b", _I)
_ENVIRONMENT = re.compile(r"\b(?:terraform|tofu|terragrunt)\b(?![^\n;&|]{0,300}?\s--?target\b)", _I)
_CLUSTER = re.compile(r"\bkubectl\b[^\n;&|]{0,300}?\sdelete\b[^\n;&|]{0,300}?\s(?:all|ns|namespaces?|nodes?|pvc?|persistentvolume\w{0,8}|crds?|customresourcedefinitions?)(?:[/\s,]|\Z)", _I)


def names_one_thing(line: str) -> bool:
    return len(line) <= _LINE and not any(pattern.search(line) for pattern in (_OTHER, _WIDE, _ENVIRONMENT, _CLUSTER))


__all__ = ["names_one_thing"]
