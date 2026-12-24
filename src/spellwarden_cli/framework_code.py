"""MCP servers declared in agent framework code (engine 1.31.0, spec 6.1 to 6.5, roadmap P6-13): the command's side. It finds
the framework projects (a manifest whose text names a framework), reads their candidate source files through discovery's reader,
asks the engine (`spellwarden_scan.codeservers`) for each file's declarations, and turns what the engine could not read into the
errors and notices of the limits rule: a file that names a framework module and does not parse is the error `unreadable`, the
caps are `framework_code_limit`, the time limit is `time_limit` (an incomplete scan, exit 2, `exclude` the way out); a value
computed at run time is the notice `framework_declaration_computed`. Always on: no flag and no setting (spec decision D35)."""
from __future__ import annotations

import posixpath
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from spellwarden_scan import codeservers
from spellwarden_scan._parse_guard import TOO_MANY
from spellwarden_scan.codeservers import ComputedDeclaration, SourceRead
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.model import ConfigDocument

from spellwarden_cli.report import Notice

MAX_FILES = 20_000  # candidate source files read per scan (spec section 7)
MAX_BYTES = 256 * 2**20  # their bytes together
MAX_COMPUTED_NOTICES = 50  # `framework_declaration_computed` notices per file, then one with the count left out
EXCLUDE = "leave it out with `exclude` in .spellwarden/config.yml"
_LIMIT = (f"the framework projects hold more than {MAX_FILES:,} source files or {MAX_BYTES // 2**20} MiB of source; {{left}} "
          "not read, so no MCP server declared there was judged and the scan is incomplete: leave directories out with "
          "`exclude` in .spellwarden/config.yml")
_TIME = ("the scan's time limit was reached; {left} not read, so no MCP server declared there was judged and the scan is "
         "incomplete: split the content, leave a file out with `exclude` in .spellwarden/config.yml, or raise --time-limit")
_TRUNCATED = (f"declares more than {codeservers.MAX_ENTRIES} MCP servers; the first {codeservers.MAX_ENTRIES} were judged, "
              f"the rest were not, so the scan is incomplete: {EXCLUDE}")


@dataclass(frozen=True)
class FrameworkCode:
    """What `read_framework_code` found: the framework project directories (`""` for the scan root), one synthetic document per
    source file that declares a server, and the notices and errors. `agent_content`: a source file imports a framework or could
    not be read (r1:F6), so the scan found agent content even when no declaration gave a server."""
    projects: tuple[str, ...] = ()
    documents: tuple[ConfigDocument, ...] = ()
    notices: tuple[Notice, ...] = ()
    errors: tuple[Notice, ...] = ()
    agent_content: bool = False
    unread: tuple[str, ...] = ()  # 1.46.0: the files a limit left unread


def framework_projects(paths: Iterable[str], read: Callable[[str], bytes | None]) -> tuple[str, ...]:
    """The directories of the manifests whose text names a framework (`codeservers.project_frameworks`), sorted."""
    found: set[str] = set()
    for path in sorted(paths):
        if codeservers.is_manifest(path):
            content = read(path)
            if content is not None and codeservers.project_frameworks(path, content):
                found.add(posixpath.dirname(path))
    return tuple(sorted(found))


def in_project(path: str, projects: frozenset[str]) -> bool:
    """Whether `path` lies in the subtree of one of `projects` (directories, `""` for the scan root)."""
    if "" in projects:
        return True
    directory = posixpath.dirname(path)
    while directory:
        if directory in projects:
            return True
        directory = posixpath.dirname(directory)
    return False


def _files(count: int) -> str:
    return "1 file was" if count == 1 else f"{count:,} files were"


def _this_and(after: int) -> str:
    if after == 0:
        return "this file was"
    return f"this file and {after:,} more framework source {'file' if after == 1 else 'files'} after it were"


def unread_message(module: str, result: SourceRead) -> str:
    """The message of the error `unreadable` for a candidate that names `module` in an import and was not read (spec 6.2)."""
    lead = f"names the declaration class {module} but" if module in codeservers.CLASS_NAMES else \
        f"{'may name' if module == codeservers.NOT_TOLD else 'names'} {module} in an import but"
    line = f", line {result.error_line}" if result.error_line is not None else ""
    if result.error == "not_utf8":
        return (f"{lead} is not UTF-8 text; its MCP servers were not read, so the scan is incomplete: save it as UTF-8, or "
                f"{EXCLUDE}")
    if result.error == "language_mismatch":
        return (f"{lead} names more than one language for its cells ({result.error_detail}{line}), so which reader applies "
                f"is not known; its MCP servers were not read, so the scan is incomplete: make its kernel and language "
                f"fields agree, or {EXCLUDE}")
    if result.error == "language":
        return (f"{lead} is a notebook of the kernel language {result.error_detail}, which the scanner does not read (it reads "
                f"Python, JavaScript and TypeScript notebooks); its MCP servers were not read, so the scan is incomplete: "
                f"{EXCLUDE}")
    if result.error == "reader":
        return (f"{lead} stopped the reader on an unexpected error ({result.error_detail}); its MCP servers were not read, so "
                f"the scan is incomplete: report it as a fault of the scanner, or {EXCLUDE}")
    if result.error == "encoding":
        return (f"{lead} cannot be decoded as Python decodes it ({result.error_detail}); its MCP servers were not read, so the "
                f"scan is incomplete: save it as UTF-8, or {EXCLUDE}")
    if result.error == "not_notebook":
        return (f"{lead} is not a notebook of nbformat 4 ({result.error_detail}{line}); its MCP servers were not read, so the "
                f"scan is incomplete: fix the notebook, or {EXCLUDE}")
    if result.error == "too_deep":
        return (f"{lead} is nested too deeply to read ({result.error_detail}); its MCP servers were not read, so the scan is "
                f"incomplete: {EXCLUDE}")
    if result.error == "error_region":
        return (f"{lead} tree-sitter could not read it ({result.error_detail}{line}); its MCP servers were not read, so the scan "
                f"is incomplete: make it parse, or {EXCLUDE}")
    if (result.error_detail or "").startswith(TOO_MANY):  # 1.47.0: refused alike on every Python, so a newer one is no way out
        return (f"{lead} holds {TOO_MANY}{line}, and the scanner does not read such a source; its MCP servers were not read, so "
                f"the scan is incomplete: shorten the run, or {EXCLUDE}")
    version = f"{sys.version_info[0]}.{sys.version_info[1]}"
    return (f"{lead} does not parse under Python {version} ({result.error_detail}{line}); its MCP servers were not read, so the "
            f"scan is incomplete: make it parse, scan with a newer Python, or {EXCLUDE}")


def _computed_message(path: str, item: ComputedDeclaration) -> str:
    if item.form == "%%writefile":  # a notebook cell written to a file, not run as code here (review F10)
        return (f"{path}:{item.line} %%writefile: not judged, a cell magic the scanner does not read as code holds a framework "
                f"import or a declaration class: {', '.join(item.fields)}; the scan judges that file only where it is in the "
                "scan")
    return (f"{path}:{item.line} {item.form}: not judged, computed at run time (a variable, a call or a parameter): "
            f"{', '.join(item.fields)}")


def computed_notices(path: str, computed: Sequence[ComputedDeclaration]) -> list[Notice]:
    """One `framework_declaration_computed` notice per declaration, at most `MAX_COMPUTED_NOTICES` per file and then one with the
    count left out (an output cap: every declaration was read)."""
    notices = [Notice("framework_declaration_computed", path, _computed_message(path, item))
               for item in computed[:MAX_COMPUTED_NOTICES]]
    if len(computed) > MAX_COMPUTED_NOTICES:
        notices.append(Notice("framework_declaration_computed", path,
                              f"{len(computed) - MAX_COMPUTED_NOTICES} more declarations of this file hold values computed at "
                              "run time; they were read but are not listed"))
    return notices


def read_framework_code(paths: Iterable[str], read: Callable[[str], bytes | None], *,
                        deadline: Deadline | None = None, before: frozenset[str] = frozenset()) -> FrameworkCode:
    """Every candidate source file of every framework project, in path order, under the caps of spec section 7. `read` is
    discovery's reader (`_Builder.read`: cached, and it reports a file it cannot read as an error itself). `before`: the files
    another reading judged, which are not read again and use up no limit."""
    listed = sorted(paths)
    projects = framework_projects(listed, read)
    if not projects:
        return FrameworkCode()
    wanted = frozenset(projects)
    candidates = [path for path in listed if codeservers.is_candidate(path) and in_project(path, wanted) and path not in before]
    documents: list[ConfigDocument] = []
    notices: list[Notice] = []
    errors: list[Notice] = []
    size = 0
    importing = False
    unread: list[str] = []
    for index, path in enumerate(candidates):
        left = len(candidates) - index - 1
        if deadline is not None and deadline.expired():
            errors.append(Notice("time_limit", path, _TIME.format(left=_this_and(left))))
            break
        if index >= MAX_FILES:
            unread = candidates[index:]
            errors.append(Notice("framework_code_limit", "", _LIMIT.format(left=_files(left + 1))))
            break
        content = read(path)
        if content is None:
            continue
        size += len(content)
        if size > MAX_BYTES:
            unread = candidates[index:]
            errors.append(Notice("framework_code_limit", "", _LIMIT.format(left=_files(left + 1))))
            break
        module = codeservers.framework_module_named(path, content)
        if module is None:
            continue
        result = codeservers.read_source(path, content, deadline=deadline)
        importing = importing or result.imports
        if result.error == "time_limit":  # the deadline passed while this file was read (r1:F2)
            errors.append(Notice("time_limit", path, _TIME.format(left=_this_and(left))))
            break
        if result.error is not None:
            errors.append(Notice("unreadable", path, unread_message(module, result)))
            continue
        if result.document is not None:
            documents.append(result.document)
            if result.document.truncated:
                errors.append(Notice("truncated", path, _TRUNCATED))
        notices.extend(computed_notices(path, result.computed))
    return FrameworkCode(projects, tuple(documents), tuple(notices), tuple(errors),
                         agent_content=importing or bool(documents or notices or errors), unread=tuple(unread))


__all__ = ["MAX_BYTES", "MAX_COMPUTED_NOTICES", "MAX_FILES", "FrameworkCode", "computed_notices", "framework_projects",
           "in_project", "read_framework_code", "unread_message"]
