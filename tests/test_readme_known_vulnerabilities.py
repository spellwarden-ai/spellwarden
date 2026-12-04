"""Engine 1.31.0 (spec 9, 4.6): the README and CHANGELOG text of P6-8. The README says what the lookup reads and does not read,
the two ways and what each sends, the severity rules, the limits by tier, the baseline, connected mode, the data's sources and
licences and the compatibility of the new keys; the CHANGELOG has the P6-8 sub-section under the one 1.31.0 heading and records
`packaging` with its licence. Plain English: no em dash, no en dash, no exclamation mark in the new text."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
FLAT = " ".join(README.split())
HEADING = "### Known vulnerabilities: `--osv` and `--osv-db`"


def section() -> str:
    start = README.index(HEADING)
    return README[start:README.index("\n### ", start + len(HEADING))]


def entry() -> str:
    start = CHANGELOG.index("## 1.31.0 (2026-12-04)")
    return CHANGELOG[start:CHANGELOG.index("\n## 1.30.1", start)]


def test_the_section_says_what_is_read_how_and_what_is_sent():
    text = " ".join(section().split())
    for needle in ("spellwarden osv download DIR [--ecosystem npm|PyPI]...", "spellwarden scan [PATH] --osv-db DIR",
                   "spellwarden scan [PATH] --osv [--osv-cache DIR]", "each package name and version to OSV.dev, a Google service",
                   "never a settings key, so the scanned revision cannot choose the database the scan trusts",
                   "`--osv` is off, as `--probe` is (the notice `osv_fork_disabled`)", "When both are given, the offline database is used",
                   "is never sent, and is counted in the notice `osv_not_looked_up`", "checks the MD5 the server states in `X-Goog-Hash`",
                   "the error `osv_db_unusable` (exit 2)", "an internal package that shares a public name is matched",
                   "looked up only for records that affect every version", "Not read: `package.json`", "`pdm.lock`",
                   "docker images (OSV has no ecosystem for container images", "whether vulnerable code is reachable",
                   "SW-DEP-002 (Known malicious package) is critical and a malicious indicator", "GitHub's `MODERATE` is medium",
                   "CVSS v4 and v2 are not computed", "keeps its finding at medium (the notice `osv_record_unread`)",
                   "No preset changes either rule", "it says \"no known vulnerabilities\" only when every package was looked up",
                   "the notice `osv_lookup_incomplete` with the counts", "Connected mode does not upload SW-DEP findings yet",
                   "GitHub Advisory Database (CC BY 4.0", "https://github.com/advisories", "PyPI Advisory Database (CC BY 4.0)",
                   "OpenSSF Malicious Packages (Apache-2.0)", "OSV.dev's own conversions (CC BY 4.0)",
                   "a baseline entry (30 days at most) is the reviewed way out", "measured on the oracle design before release"):
        assert needle in text, needle


def test_the_other_sections_name_the_lookup():
    for needle in ("known vulnerabilities and malicious packages among the npm and PyPI packages a repository pins or a server "
                   "launches, when you ask for it with [`--osv` or `--osv-db`](#known-vulnerabilities---osv-and---osv-db)",
                   "or look up known vulnerabilities unless you ask for it with `--osv` or `--osv-db`",
                   "[--osv | --no-osv] [--osv-db DIR] [--osv-cache DIR]", "spellwarden osv download DIR [--ecosystem npm|PyPI]...",
                   "--rule SW-REG-NNN|SW-ORG-NNN|SW-DEP-NNN", "| Dependency manifest | with `--osv` or `--osv-db` only, since 1.31.0:",
                   "an `--osv-db` directory that holds no database (since 1.31.0)",
                   "at most 1,000 manifests a scan, 256 MiB of manifests in all (the files `-r` names included), 50,000 entries a "
                   "manifest and 200,000 distinct packages (`dependencies_limit`)",
                   "at most 20 `querybatch` requests, 10 pages a query, 1,000 record fetches", "at most 500 SW-DEP findings",
                   "Since 1.31.0 the key `osv` (`true` or `false`) turns the online lookup",
                   "`prune` keeps an entry that names one and `list` shows it as `lookup`",
                   "SW-DEP-001 and SW-DEP-002 (since 1.31.0) are measured on the oracle design",
                   "`^SW-(SKL|MCP|CFG|REG|A2A|DEP|ORG)-[0-9]{3}$`", "A SW-DEP finding holds `advisory`",
                   "the report holds `dependencies` when `--osv` or `--osv-db` ran a lookup",
                   "`packaging` (Apache-2.0 OR BSD-2-Clause), PyPA's reference implementation of Python version ordering"):
        assert needle in FLAT, needle


def test_the_changelog_has_the_p6_8_sub_section_under_the_one_heading():
    text = " ".join(entry().split())
    assert CHANGELOG.count("## 1.31.0 (2026-12-04)") == 1 and "### P6-8: known vulnerabilities and malicious packages" in entry()
    assert entry().index("### P6-8") < entry().index("### P6-13")
    for needle in ("Rules version 2026.12.5 (70 rules)", "`SW-DEP-001` Dependency with a known vulnerability",
                   "`SW-DEP-002` Known malicious package", "`dependencies_limit`", "`osv_db_unusable`",
                   "`dependency_findings_not_uploaded`", "`packaging` (Apache-2.0 OR BSD-2-Clause)", "the `cvss` package (LGPL) is not used",
                   "without either it makes no network call"):
        assert needle in text, needle


def test_the_new_text_is_plain():
    new = section() + entry()[:entry().index("### P6-13")]
    for character in ("\u2014", "\u2013", "!"):
        assert character not in new, character


def entry_1_31_1() -> str:
    start = CHANGELOG.index("## 1.31.1 (2026-12-05)")
    return CHANGELOG[start:CHANGELOG.index("\n## 1.31.0", start)]


def test_1_31_1_the_section_and_limits_name_the_ecosystems_the_lookup_does_not_read():
    text = " ".join(section().split())
    for needle in ("Since 1.31.1 the manifests and lock files of the ecosystems it does not read are named, never read",
                   "Go (`go.mod`, `go.sum`, `go.work`, `go.work.sum`, and dep's", "Rust (`Cargo.toml`, `Cargo.lock`)", "`*.gemspec`",
                   "PHP (`composer.json`, `composer.lock`)", "`build.gradle.kts`, `settings.gradle`", "`*.csproj`",
                   "`Directory.Packages.props`", "Swift and Objective-C (`Package.swift`, `Package.resolved`", "`pubspec.lock`",
                   "Elixir and Erlang (`mix.exs`, `mix.lock`, `rebar.config`, `rebar.lock`)", "Deno (`deno.json`",
                   "Conda (`environment.yml`", "dep's `Gopkg.toml`, `Gopkg.lock`", "`settings.gradle`, `settings.gradle.kts`",
                   "Paket's `paket.dependencies`, `paket.lock`", "CocoaPods' `Podfile`, `Podfile.lock`",
                   "Carthage's `Cartfile`, `Cartfile.resolved`", "Pixi's `pixi.toml`, `pixi.lock`",
                   "Only these names are named: a file of any other name, and every other ecosystem",
                   "each such file is one notice `osv_not_looked_up` naming its ecosystem",
                   "a repository with no manifest at all still reads \"0 of 0 packages ...; no known vulnerabilities\"",
                   "The exit code does not change", "that manifest governs the copies and is named itself",
                   "is not named only when a file of the same ecosystem, or of a sibling tool of the same registry",
                   "stands in a directory above that copy directory, at any level",
                   "With none above, the copy is named", "(`vendor` for every ecosystem above;",
                   "`.build`, `Pods` and `Carthage` for Swift, CocoaPods and Carthage;",
                   "A symbolic link with one of these names is named the same way and never followed, wherever it leads",
                   "At most 10 such notices are written, then one with the count of the rest by ecosystem (shortened to fit 300 characters"):
        assert needle in text, needle
    assert "every other ecosystem, and" not in text
    assert ("Since 1.31.1 a manifest or lock file of an ecosystem the lookup does not read (Go, Rust, Ruby, PHP, Maven and Gradle, "
            "NuGet, Swift, CocoaPods, Carthage, Dart, Elixir, Erlang, Deno, Conda, Pixi) is the notice `osv_not_looked_up` and "
            "the lookup is incomplete") in FLAT


def test_1_31_1_the_changelog_entry_is_on_top_and_says_rules_are_unchanged():
    text = " ".join(entry_1_31_1().split())
    assert CHANGELOG.index("## 1.31.1 (2026-12-05)") < CHANGELOG.index("## 1.31.0 (2026-12-04)")
    assert CHANGELOG.count("## 1.31.1 (2026-12-05)") == 1
    for needle in ("Rules version 2026.12.5 (70 rules), unchanged", "\"go.mod: Go modules are not looked up; ...\"",
                   "SW-CFG-015", "Upgrade note:", "The exit code is unchanged",
                   "A symbolic link with one of these names is named the same way and never followed"):
        assert needle in text, needle
    for character in ("—", "–", "!"):
        assert character not in entry_1_31_1(), character
