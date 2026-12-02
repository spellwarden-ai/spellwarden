"""1.29.1 (review of 1.29.0, item c): `unpack_zip` skips, on request, a link to a directory of the tree when a judge that reads
the tree the way discovery does (`discover.archive_directory_link_ok`, the T16 condition 5 for an archive) accepts it. Without
a judge nothing changes: a link to a directory is `symlink` with `why="directory"`."""
from __future__ import annotations

import io
import stat
import warnings
import zipfile

import pytest

from spellwarden_cli import discover
from spellwarden_scan.archive import ArchiveError, unpack_zip

LINK = (stat.S_IFLNK | 0o777) << 16
SKILL = b"---\nname: a\ndescription: A skill.\n---\nDo a.\n"
JUDGE = discover.archive_directory_link_ok


def _zip(files: list[tuple[str, bytes]], links: list[tuple[str, bytes]] = (), *, top: str | None = "repo-main") -> bytes:
    buffer = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        warnings.simplefilter("ignore")
        for name, content in files:
            info = zipfile.ZipInfo(f"{top}/{name}" if top else name)
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
        for name, target in links:
            info = zipfile.ZipInfo(f"{top}/{name}" if top else name)
            info.external_attr = LINK
            archive.writestr(info, target)
    return buffer.getvalue()


def _refused(data: bytes, **kwargs) -> ArchiveError:
    with pytest.raises(ArchiveError) as caught:
        unpack_zip(data, **kwargs)
    return caught.value


SKILLS = _zip([("skills/a/SKILL.md", SKILL)], [(".agents/skills", b"../skills")])


def test_without_a_judge_a_link_to_a_directory_is_still_refused():
    error = _refused(SKILLS)
    assert (error.code, error.why) == ("symlink", "directory")


def test_a_judge_that_accepts_skips_the_link_and_records_it():
    skipped: list[tuple[str, str]] = []
    files = unpack_zip(SKILLS, directory_link=JUDGE, skipped_links=skipped)
    assert files == {"skills/a/SKILL.md": SKILL}
    assert skipped == [(".agents/skills", "skills")]


def test_a_judge_without_an_out_list_still_skips():
    assert unpack_zip(SKILLS, directory_link=JUDGE) == {"skills/a/SKILL.md": SKILL}


def test_the_judge_is_called_with_the_link_the_target_and_every_regular_file():
    calls: list[tuple[str, str, frozenset[str]]] = []

    def judge(link: str, target: str, files: frozenset[str]) -> bool:
        calls.append((link, target, files))
        return False

    assert _refused(SKILLS, directory_link=judge).why == "directory"
    assert calls == [(".agents/skills", "skills", frozenset({"skills/a/SKILL.md"}))]


def test_a_judge_that_declines_leaves_the_refusal():
    assert _refused(SKILLS, directory_link=lambda *_: False).why == "directory"


def test_a_directory_with_a_configuration_document_only_the_link_would_read_is_refused():
    data = _zip([("agent-config/settings.json", b"{}"), ("agent-config/x.md", b"x")], [(".claude", b"agent-config")])
    skipped: list[tuple[str, str]] = []
    assert _refused(data, directory_link=JUDGE, skipped_links=skipped).why == "directory"
    assert skipped == []


def test_a_target_that_holds_another_link_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL), ("skills/b.md", b"b")], [(".agents/skills", b"../skills"),
                                                                       ("skills/c.md", b"b.md")])
    assert _refused(data, directory_link=JUDGE).why == "directory"


def test_a_target_that_holds_a_link_at_any_depth_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL), ("skills/a/b.md", b"b")], [(".agents/skills", b"../skills"),
                                                                         ("skills/a/c.md", b"b.md")])
    assert _refused(data, directory_link=JUDGE).why == "directory"


@pytest.mark.parametrize("text", [b"..", b"../", b"."])
def test_a_link_to_the_tree_root_is_refused(text):
    data = _zip([("skills/a/SKILL.md", SKILL)], [("docs/up", text)] if text != b"." else [("up", text)])
    assert _refused(data, directory_link=lambda *_: True).why == "directory"


def test_a_link_to_its_own_parent_directory_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL)], [("skills/a/self", b".")])
    assert _refused(data, directory_link=lambda *_: True).why == "directory"


def test_a_link_to_a_directory_that_holds_it_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL)], [("skills/a/deep/loop", b"../../a")])
    assert _refused(data, directory_link=lambda *_: True).why == "directory"


def test_a_link_to_the_named_root_is_refused():
    data = _zip([("skill/SKILL.md", SKILL), ("skill/docs/x.md", b"x")], [("skill/docs/back", b"..")])
    assert _refused(data, root="skill", directory_link=lambda *_: True).why == "directory"


def test_under_a_named_root_a_directory_inside_it_is_skipped():
    data = _zip([("skill/SKILL.md", SKILL), ("skill/docs/x.md", b"x")], [("skill/links/docs", b"../docs")])
    skipped: list[tuple[str, str]] = []
    files = unpack_zip(data, root="skill", directory_link=JUDGE, skipped_links=skipped)
    assert sorted(files) == ["skill/SKILL.md", "skill/docs/x.md"]
    assert skipped == [("skill/links/docs", "skill/docs")]


def test_a_link_to_a_link_is_still_a_chain_with_a_judge():
    data = _zip([("skills/a/SKILL.md", SKILL), ("x.md", b"x")], [("one", b"x.md"), ("two", b"one")])
    assert _refused(data, directory_link=lambda *_: True).why == "chain"


def test_a_file_link_is_followed_as_before_with_a_judge():
    data = _zip([("AGENTS.md", b"rules")], [("CLAUDE.md", b"AGENTS.md")])
    assert unpack_zip(data, directory_link=JUDGE) == {"AGENTS.md": b"rules", "CLAUDE.md": b"rules"}
    assert unpack_zip(data) == {"AGENTS.md": b"rules", "CLAUDE.md": b"rules"}


def test_a_skip_directory_target_is_refused_by_the_judge():
    assert JUDGE("a/link", "node_modules/pkg", frozenset({"node_modules/pkg/x.md"})) is False


def test_the_judge_accepts_a_directory_whose_files_read_the_same_through_the_link():
    assert JUDGE(".agents/skills", "skills", frozenset({"skills/a/SKILL.md", "skills/a/ref.md"})) is True


@pytest.mark.parametrize(("link", "name"), [(".claude", "settings.json"), (".github/hooks", "x.json"), (".cursor/rules", "r.mdc"),
                                            (".well-known", "agent.json"), (".gemini", "settings.json")])
def test_the_judge_refuses_a_file_the_link_path_would_read_differently(link, name):
    assert JUDGE(link, "d", frozenset({f"d/{name}"})) is False


@pytest.mark.parametrize("name", [".mcp.json", "hooks/hooks.json", ".claude-plugin/plugin.json", "AGENTS.md", "a/SKILL.md",
                                  "agent-card.json"])
def test_the_judge_accepts_a_file_read_at_any_depth_the_same_way(name):
    assert JUDGE("links/d", "d", frozenset({f"d/{name}"})) is True


def test_the_judge_folds_case_like_discovery():
    assert JUDGE(".claude", "d", frozenset({"d/Settings.JSON"})) is False


def test_the_judge_reads_only_the_files_under_the_target():
    assert JUDGE(".claude", "d", frozenset({"d/x.md", "other/settings.json"})) is True
