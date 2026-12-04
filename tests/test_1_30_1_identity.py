"""Engine 1.30.1 (spec 5.1.1 to 5.1.3; claims A1, A4, A5, A6): `identity.package_hashes` gives the folded scan hash and identity of
a skill package with accepted directory links exactly as the hosted registry does (the brief's golden vectors), refuses a link the
identity would leave uncovered or whose digest cannot be written (`LinkRefused`), `scan_skill_package(..., directory_links=...)`
returns those hashes and is byte for byte 1.30.0's without them, and `link_digest_input` and `DIGEST_HEADER` moved into the
engine while `spellwarden_cli.archive_links` re-exports the very same objects."""
from __future__ import annotations

import pytest

from spellwarden_scan import RuleSet, identity, scan_skill_package
from spellwarden_scan.canonical import canonical_sha256
from spellwarden_scan.identity import LinkRefused, PackageHashes, fold, link_digest_input, package_hashes

SKILL = b"---\nname: x\ndescription: A test skill\nversion: 1.0.0\nlicense: MIT\n---\nRead the plan and summarise it.\n"
INNER = b"---\nname: inner\ndescription: An inner skill\nversion: 1.0.0\nlicense: MIT\n---\nList the steps.\n"
GOLDEN = {"skills/x/SKILL.md": SKILL, "skills/x/refs/c.md": b"See the plan.\n", "skills/x/inner/SKILL.md": INNER,
          "README.md": b"repo\n"}
CHANGED = {**GOLDEN, "skills/x/refs/c.md": b"See the plan, changed.\n"}
NESTED = {**GOLDEN, "skills/x/inner/notes/n.md": b"note\n"}
AGENTS = [("skills/x/.agents/skills", "skills/x/refs")]
NESTED_LINK = [("skills/x/inner/shared", "skills/x/inner/notes")]
INNER_ROOTS = ("skills/x/inner",)
PAIRS = {
    "golden": ("b248f12aa501480c6c5243ab84c33afb2360a16b93d58c918b80e0b3b379285d",
               "8f94ce61f09029017709b8f63da4732d6412f2b089060fb1e9762995d1b50356"),
    "golden+agents": ("7d27e2c6bc72c9491bcf5c0cb34bb0e72e0cb62d22b45ce770be0fcf2a218ef3",
                      "cc7c11f9567b57a7c44c5f9a3addd075669269e2740eea2da17574034b18b05a"),
    "changed+agents": ("2cc9e6739c728b15a1e22fc7f6413ac9b43d8aade93f84f02c0fbe795ef20465",
                       "2cc5db9f362d489f837ffe247843fcd1cdd689f5f6905a963a7db479dd912305"),
    "nested+link": ("087077b1affb38389203af26bd55e31982b2a0b09d7c6a5534a9bf2ccd44ca57",
                    "8f94ce61f09029017709b8f63da4732d6412f2b089060fb1e9762995d1b50356"),
}
DIGEST = (b"spellwarden-directory-links/1\nlink\t.agents/skills\trefs\t1\n"
          b"file\tc.md\t14\t1517138216366d096f1e5f7a08c62388310b5b3e59191edc778873eadc93de08\n")


def _top(files: dict[str, bytes]) -> dict[str, bytes]:
    return {path[len("skills/x/"):]: content for path, content in files.items() if path.startswith("skills/x/")}


@pytest.mark.parametrize("case, files, links", [("golden", GOLDEN, []), ("golden+agents", GOLDEN, AGENTS),
                                                 ("changed+agents", CHANGED, AGENTS), ("nested+link", NESTED, NESTED_LINK)])
def test_a1_the_golden_vectors_of_the_hosted_registry(case, files, links):
    assert package_hashes(files, "skills/x", INNER_ROOTS, links) == PackageHashes(*PAIRS[case])


def test_a1_the_digest_input_of_golden_with_agents_and_the_fold():
    identified = identity.package_files(GOLDEN, "skills/x", INNER_ROOTS).files
    assert link_digest_input(identified, [(".agents/skills", "refs")]) == DIGEST
    assert fold(PAIRS["golden"][1], DIGEST) == PAIRS["golden+agents"][1]
    assert fold(PAIRS["golden"][0], DIGEST) == PAIRS["golden+agents"][0]  # the scan digest equals the identity digest here


def test_a1_the_same_skill_at_the_top_of_an_archive_has_the_same_hashes():
    got = package_hashes(_top(GOLDEN), "", ("inner",), [(".agents/skills", "refs")])
    assert got == PackageHashes(*PAIRS["golden+agents"])


def test_a1_without_links_the_hosted_no_link_values():
    files = {**GOLDEN, "skills/x/node_modules/x/index.js": b"x"}
    assert package_hashes(GOLDEN, "skills/x", INNER_ROOTS, ()) == PackageHashes(*PAIRS["golden"])
    assert package_hashes(files, "skills/x", INNER_ROOTS, ()).package_sha256 is None  # unhashable: no link is looked at
    assert package_hashes(files, "skills/x", INNER_ROOTS, AGENTS).package_sha256 is None


@pytest.mark.parametrize("link", ["skills/x/.DS_Store", "skills/x/.git", "skills/x/__MACOSX", "skills/x/inner/more"])
def test_a4_a_link_the_identity_would_leave_uncovered_is_refused(link):
    links = [(link, "skills/x/refs")]
    if link.startswith("skills/x/inner/"):  # a link of the nested skill is not in the identity, so nothing is refused
        assert package_hashes(GOLDEN, "skills/x", INNER_ROOTS, links).package_sha256 == PAIRS["golden"][1]
        return
    with pytest.raises(LinkRefused) as refused:
        package_hashes(GOLDEN, "skills/x", INNER_ROOTS, links)
    assert (refused.value.link, refused.value.why) == (link, "uncovered") and link in str(refused.value)


def test_a4_a_link_to_a_nested_skill_is_refused():
    with pytest.raises(LinkRefused) as refused:
        package_hashes(GOLDEN, "skills/x", INNER_ROOTS, [("skills/x/.agents/skills", "skills/x/inner")])
    assert (refused.value.link, refused.value.why) == ("skills/x/.agents/skills", "uncovered")


def test_a4_a_dependency_directory_makes_the_package_unhashable_before_any_link_is_judged():
    files = {**GOLDEN, "skills/x/node_modules/a.js": b"x"}
    got = package_hashes(files, "skills/x", INNER_ROOTS, [("skills/x/.agents/skills", "skills/x/node_modules")])
    assert got.package_sha256 is None


def test_a4_a_name_that_cannot_be_written_is_refused_with_link_name():
    files = {**GOLDEN, "skills/x/refs/a\tb.md": b"x"}
    with pytest.raises(LinkRefused) as refused:
        package_hashes(files, "skills/x", INNER_ROOTS, AGENTS)
    assert (refused.value.link, refused.value.why) == ("skills/x/.agents/skills", "link_name")
    with pytest.raises(LinkRefused) as named:  # a target that is a file of `files`
        package_hashes(GOLDEN, "skills/x", INNER_ROOTS, [("skills/x/.agents/skills", "skills/x/refs/c.md")])
    assert named.value.why == "link_name"


def test_a4_the_first_link_that_fails_alone_is_named():
    files = {**GOLDEN, "skills/x/more/a\nb.md": b"x"}
    links = [("skills/x/.agents/skills", "skills/x/refs"), ("skills/x/.claude/skills", "skills/x/more")]
    with pytest.raises(LinkRefused) as refused:
        package_hashes(files, "skills/x", INNER_ROOTS, links)
    assert refused.value.link == "skills/x/.claude/skills" and refused.value.why == "link_name"


@pytest.mark.parametrize("link, target", [("README.md", "skills/x/refs"), ("skills/x/.agents/skills", "../refs"),
                                          ("skills/x/.agents/skills", "/abs"), ("skills/x", "skills/x/refs")])
def test_a4_a_link_or_target_outside_the_root_is_a_caller_error(link, target):
    with pytest.raises(LinkRefused) as refused:
        package_hashes(GOLDEN, "skills/x", INNER_ROOTS, [(link, target)])
    assert (refused.value.link, refused.value.why) == (link, "uncovered")
    assert isinstance(refused.value, ValueError)


def test_a5_scan_skill_package_folds_with_directory_links_and_is_unchanged_without():
    rules = RuleSet.baseline()
    plain = scan_skill_package(GOLDEN, rules, root="skills/x", nested_roots=INNER_ROOTS)
    assert plain.sha256 == canonical_sha256(GOLDEN)  # 1.30.0: over every file as given
    assert plain.package_sha256 == PAIRS["golden"][1]
    again = scan_skill_package(GOLDEN, rules, root="skills/x", nested_roots=INNER_ROOTS, directory_links=())
    assert again.to_dict() == plain.to_dict()
    folded = scan_skill_package(GOLDEN, rules, root="skills/x", nested_roots=INNER_ROOTS, directory_links=AGENTS)
    assert (folded.sha256, folded.package_sha256) == PAIRS["golden+agents"]
    assert folded.findings == plain.findings and folded.metadata == plain.metadata


def test_a5_a_refused_link_raises_before_anything_is_judged():
    with pytest.raises(LinkRefused):
        scan_skill_package(GOLDEN, RuleSet.baseline(), root="skills/x", nested_roots=INNER_ROOTS,
                           directory_links=[("skills/x/.DS_Store", "skills/x/refs")])


def test_a6_the_command_module_re_exports_the_same_objects():
    from spellwarden_cli import archive_links

    assert archive_links.link_digest_input is identity.link_digest_input
    assert archive_links.DIGEST_HEADER is identity.DIGEST_HEADER == "spellwarden-directory-links/1"
    assert identity.is_plain_path("a/b", "a") and not identity.is_plain_path("a", "a") and not identity.is_plain_path("../a", "")
