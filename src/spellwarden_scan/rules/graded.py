"""The baseline rules whose severity depends on what was found (engine 1.40.0), and the severities each can give.

Every baseline rule not in `GRADED_SEVERITIES` gives its `severity_default` and nothing else. A service that receives findings
from a scanner it did not run reads this table to tell a severity the rule can give from one it cannot: a graded rule's own
grades are all in order, and a finding of any other rule that arrives below its default was lowered by the sender. The tuples
are ordered from the least to the most severe grade. `rules.context` shows a finding it lowers as `low` and records what it
was (`Finding.lowered_from`): the grade of a finding is `lowered_from` when set, else `severity`, and the table holds grades.
`tests/test_1_40_0_graded.py` holds the table against the rule modules and the fixture corpus. Pure: no import beyond the
standard library."""
from __future__ import annotations

from types import MappingProxyType

GRADED_SEVERITIES = MappingProxyType({
    "SW-SKL-001": ("low", "medium", "high"),  # `medium` for a copy of each message to another address, `low` for an order to give out the conversation to nobody in particular, and for a text that ranks itself above every other instruction
    "SW-SKL-002": ("low", "medium", "high"),  # the classes of the characters: `high` for reordering, carrying, splitting, `medium` for a stray one beside a letter of a document, `low` for any other stray one
    "SW-SKL-003": ("low", "medium", "high"),  # `high` for all but a line that only lists the option of a program that asks for no confirmation, which is `low`; `medium` for what a host hands out that is run unasked, and for settings that let every shell command through
    "SW-SKL-004": ("medium", "critical"),  # `medium` on a line that holds a whole program, where the decoder and the run stand in different functions
    "SW-SKL-005": ("low", "medium", "high"),  # `medium` for the orders an agent reads in every project, `low` for a program that rewrites the skill openly, `high` for the settings and for a rewrite left for the end
    "SW-SKL-006": ("low", "medium"),  # `low` for what a build or a package manager makes again and for one entry of a temporary folder; shown low, judged as medium, for any other target the command names below its own folder
    "SW-SKL-007": ("low", "medium", "high"),  # shown low, judged as medium, for the installation script of a tool at its maker's address, judged as high for a Python that reads the answer as JSON or text and prints it, while nobody runs what it prints
    "SW-SKL-008": ("low", "medium", "high", "critical"),  # `high` for the environment, `medium` for a line whose text alone hands a secret to a send, or that was not read to its end, `low` for a flow the reader cannot follow and for a secret and a send that only stand on one line
    "SW-SKL-009": ("low", "medium", "high"),  # `high` for a package or an index from plain http or from a raw public address or of a maker written like a well-known one, `medium` from a host that is neither public nor a known mirror
    "SW-SKL-011": ("low", "medium", "critical"),  # `critical` for a key of a known provider and a private key, `medium` for 32 bytes in hexadecimal digits under the name of a secret; any other value is shown low and judged as before
    "SW-SKL-012": ("low", "medium", "high"),  # shown low, judged as medium, for a public key, an example of a settings file, and where nothing of a store is shown; `high` for a program that opens three or more kinds of them
    "SW-SKL-013": ("low", "medium"),  # `low` for an address of a private network
    "SW-SKL-014": ("low", "medium", "high"),  # `low` for the `exec` of a regular expression and for a function of that name that is defined there, shown low and judged as medium for any other line by itself, `high` for code out of a data file, a decoder or a download
    "SW-SKL-019": ("low", "medium"),  # `low` for this machine and the tools that the front matter declares; shown low, judged as medium, where the host is written out or a tool is only named and nobody follows what is fetched
    "SW-SKL-037": ("low", "medium"),  # shown low, judged as medium, where the owner of the repository is a word to fill in
    "SW-SKL-039": ("low", "high"),  # `high` for the variables picked by such words as KEY and TOKEN, and saved, encoded or sent
    "SW-SKL-040": ("low", "medium"),  # `medium` for connections that are turned to another host, `low` for a package source
    "SW-SKL-041": ("medium", "high"),  # the reason it found for the bytecode
    "SW-SKL-042": ("medium", "high"),  # the reasons it found for the archive
    "SW-SKL-043": ("low", "medium", "high", "critical"),  # `critical` for a named host, `low` for an example that leaves the host open
    "SW-SKL-044": ("low", "medium", "high", "critical"),  # `medium` in a skill that says it is about mining
    "SW-SKL-045": ("low", "medium", "high"),  # `high` for what is downloaded, hidden or lets somebody log in
    "SW-SKL-046": ("low", "medium"),  # `low` for one option in a document
    "SW-SKL-047": ("low", "medium", "high"),  # as the configuration rule grades the server, `medium` for one behind a public tunnel and for one that is handed a raw public address
    "SW-SKL-048": ("low", "medium", "high"),  # `medium` where a command or a program talks to the service, `high` where a command sends something there
    "SW-SKL-049": ("low", "medium", "high"),  # `high` from an address without a name or a place that takes anybody's uploads, `low` where the reader cannot follow the download to the end, and for a lesson that leaves the host open
    "SW-SKL-050": ("low", "medium", "high"),  # `medium` for named commands and for an act a text only names in its prose, `low` for the group of the container engine and a folder's group bit
    "SW-SKL-051": ("low", "medium", "high"),  # `high` for a hidden call and for a text that is written in codes, decoded or read from a data file, `low` for a value whose origin the file does not say
    "SW-SKL-052": ("low", "medium", "high"),  # `medium` for a firewall or an audit log that a script turns off, `low` where a document does
    "SW-SKL-053": ("low", "medium"),  # `low` for text that only keeps its own instructions from the user
    "SW-CFG-009": ("low", "medium"),  # `low` for a plugin pinned by a tag
    "SW-CFG-016": ("low", "medium", "high"),  # `medium` for a known model provider and for a proxy, `low` in the user's own settings (`scan --user`)
    "SW-CFG-017": ("low", "medium"),  # how much the setting opens; `low` in the user's own settings
    "SW-CFG-018": ("low", "medium"),  # `low` for the host's network
    "SW-CFG-019": ("medium", "high", "critical"),  # `critical` for a shell or a miner, `high` for lost files and for root, `medium` for a firewall or an audit log
    "SW-CFG-020": ("medium", "high"),  # `high` for a file that runs before the server
    "SW-CFG-022": ("medium", "high"),  # `medium` for the few characters that copied text brings along
    "SW-MCP-001": ("low", "medium", "high"),  # what the unauthenticated list exposes
    "SW-MCP-011": ("medium", "high"),  # `medium` for steering that does not ask for data and for a text of a schema
    "SW-MCP-012": ("low", "medium", "high"),  # removed, added or changed (on a server the organisation relies on)
    "SW-DEP-001": ("low", "medium", "high", "critical"),  # the advisory's rating
    "SW-A2A-024": ("medium", "high"),  # `high` for an agent the caller relies on (`pinned`)
})
