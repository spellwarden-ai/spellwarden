"""1.29.1 (owner decision 2, review of 1.29.0 item c): `unpack_zip` records, on request, a link to a directory of the tree in the
list passed as `directory_links` and leaves it out of the files, instead of refusing it with `why="directory"`. The record is
not a judgement: the caller must judge every recorded link with `spellwarden_cli.archive_links.judge` (tests/cli). Without the
list nothing changes."""
from __future__ import annotations

import io
import stat
import warnings
import zipfile

import pytest

from spellwarden_scan.archive import MAX_DIRECTORY_LINKS, ArchiveError, unpack_zip

LINK = (stat.S_IFLNK | 0o777) << 16
SKILL = b"---\nname: a\ndescription: A skill.\n---\nDo a.\n"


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


def test_without_a_list_a_link_to_a_directory_is_still_refused():
    error = _refused(SKILLS)
    assert (error.code, error.why) == ("symlink", "directory")


def test_with_a_list_the_link_is_recorded_and_left_out_of_the_files():
    found: list[tuple[str, str]] = []
    files = unpack_zip(SKILLS, directory_links=found)
    assert files == {"skills/a/SKILL.md": SKILL}
    assert found == [(".agents/skills", "skills")]


def test_the_old_round_one_parameters_are_gone():
    with pytest.raises(TypeError):
        unpack_zip(SKILLS, directory_link=lambda *_: True)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        unpack_zip(SKILLS, skipped_links=[])  # type: ignore[call-arg]


def test_the_list_is_keyword_only():
    with pytest.raises(TypeError):
        unpack_zip(SKILLS, None, False, "", [])  # type: ignore[misc]


def test_with_modes_returns_the_executables_and_still_records():
    data = _zip([("skills/a/SKILL.md", SKILL)], [(".agents/skills", b"../skills")])
    found: list[tuple[str, str]] = []
    files, executable = unpack_zip(data, with_modes=True, directory_links=found)
    assert (files, executable, found) == ({"skills/a/SKILL.md": SKILL}, frozenset(), [(".agents/skills", "skills")])


def test_a_file_link_is_followed_as_before_with_a_list():
    data = _zip([("AGENTS.md", b"rules")], [("CLAUDE.md", b"AGENTS.md")])
    found: list[tuple[str, str]] = []
    assert unpack_zip(data, directory_links=found) == {"AGENTS.md": b"rules", "CLAUDE.md": b"rules"}
    assert found == [] and unpack_zip(data) == {"AGENTS.md": b"rules", "CLAUDE.md": b"rules"}


@pytest.mark.parametrize("text", [b"..", b"../", b"."])
def test_a_link_to_the_tree_root_is_refused(text):
    data = _zip([("skills/a/SKILL.md", SKILL)], [("docs/up", text)] if text != b"." else [("up", text)])
    assert _refused(data, directory_links=[]).why == "directory"


def test_a_link_to_its_own_parent_directory_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL)], [("skills/a/self", b".")])
    assert _refused(data, directory_links=[]).why == "directory"


def test_a_link_to_a_directory_that_holds_it_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL)], [("skills/a/deep/loop", b"../../a")])
    assert _refused(data, directory_links=[]).why == "directory"


def test_a_target_that_holds_another_link_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL), ("skills/b.md", b"b")], [(".agents/skills", b"../skills"),
                                                                       ("skills/c.md", b"b.md")])
    assert _refused(data, directory_links=[]).why == "directory"


def test_a_target_that_holds_a_link_at_any_depth_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL), ("skills/a/b.md", b"b")], [(".agents/skills", b"../skills"),
                                                                         ("skills/a/c.md", b"b.md")])
    assert _refused(data, directory_links=[]).why == "directory"


def test_a_link_to_a_link_is_still_a_chain_with_a_list():
    data = _zip([("skills/a/SKILL.md", SKILL), ("x.md", b"x")], [("one", b"x.md"), ("two", b"one")])
    assert _refused(data, directory_links=[]).why == "chain"


def test_a_link_to_the_named_root_is_refused():
    data = _zip([("skill/SKILL.md", SKILL), ("skill/docs/x.md", b"x")], [("skill/docs/back", b"..")])
    assert _refused(data, root="skill", directory_links=[]).why == "directory"


def test_under_a_named_root_the_recorded_paths_are_the_names_unpack_zip_gives_the_files():
    data = _zip([("skill/SKILL.md", SKILL), ("skill/docs/x.md", b"x")], [("skill/links/docs", b"../docs")])
    found: list[tuple[str, str]] = []
    files = unpack_zip(data, root="skill", directory_links=found)
    assert sorted(files) == ["skill/SKILL.md", "skill/docs/x.md"]
    assert found == [("skill/links/docs", "skill/docs")]


def test_a_link_outside_the_named_root_is_never_looked_at():
    data = _zip([("skill/SKILL.md", SKILL), ("other/a.md", b"a"), ("skill/b.md", b"b")], [("other/l", b"../other")])
    found: list[tuple[str, str]] = []
    assert sorted(unpack_zip(data, root="skill", directory_links=found)) == ["skill/SKILL.md", "skill/b.md"]
    assert found == []


def test_a_case_variant_of_the_target_holding_a_file_is_refused():
    # On a case-insensitive extractor `Agent-Config/settings.json` lands in `agent-config/`, which nobody judged.
    data = _zip([("agent-config/notes.md", b"n"), ("Agent-Config/settings.json", b"{}")], [(".claude", b"agent-config")])
    error = _refused(data, directory_links=[])
    assert (error.code, error.why) == ("symlink", "directory")


def test_a_case_variant_of_the_target_holding_a_link_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL), ("docs/x.md", b"x")], [(".agents/skills", b"../skills"), ("Skills/b", b"../docs")])
    with pytest.raises(ArchiveError):
        unpack_zip(data, directory_links=[])


def test_a_link_inside_a_case_variant_of_its_target_is_refused():
    data = _zip([("skills/a/SKILL.md", SKILL)], [("Skills/loop", b"../skills")])
    error = _refused(data, directory_links=[])
    assert (error.code, error.why) == ("symlink", "directory")


@pytest.mark.parametrize("name", ["l/dot.", "l/space ", "l/c:d"])
def test_a_link_whose_own_name_a_windows_extractor_renames_is_refused(name):
    data = _zip([("d/f.md", b"f")], [(name, b"../d")])
    assert _refused(data, directory_links=[]).code == "unsafe_path"


def test_a_target_without_a_regular_file_is_refused():
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(zipfile.ZipInfo("repo-main/README.md"), b"r")
        handle.writestr(zipfile.ZipInfo("repo-main/empty/"), b"")
        link = zipfile.ZipInfo("repo-main/l")
        link.external_attr = LINK
        handle.writestr(link, b"empty")
    error = _refused(archive.getvalue(), directory_links=[])
    assert (error.code, error.why) == ("symlink", "directory")


def test_links_past_the_cap_are_refused_and_the_cap_many_are_recorded():
    count = MAX_DIRECTORY_LINKS + 1
    data = _zip([("d/f.md", b"f")], [(f"l/{index:03d}", b"../d") for index in range(count)])
    found: list[tuple[str, str]] = []
    error = _refused(data, directory_links=found)
    assert (error.code, error.why) == ("symlink", "directory")
    within = _zip([("d/f.md", b"f")], [(f"l/{index:03d}", b"../d") for index in range(MAX_DIRECTORY_LINKS)])
    recorded: list[tuple[str, str]] = []
    assert unpack_zip(within, directory_links=recorded) == {"d/f.md": b"f"}
    assert len(recorded) == MAX_DIRECTORY_LINKS
    assert recorded == sorted(recorded)
