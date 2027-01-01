# Presets

`--preset strict|balanced|low-noise` (since 1.18.0), the setting `preset` in `.spellwarden/config.yml` and the variable `SPELLWARDEN_PRESET` change the severity of named rules, or leave a rule's findings out of the reports, from the table below. As for every setting, the flag wins over the environment, which wins over the file; without any of them there is no preset.

- **`balanced`** is each rule's own severity: the scanner's behaviour without a preset. With `balanced`, or no preset, nothing changes at all: every report and exit code is the one a scan without presets writes, with no notice and no added field.
- **`strict`** raises the medium rules that describe a direct risk (credentials, code execution, exfiltration paths, authentication) to high, so they fail a scan at every level but `critical` and `never`, and the low metadata rules to medium. Since 2.0.0 it also raises the milder findings of the rules that weigh what they find ([what a finding weighs](rules.md#what-a-finding-weighs-since-200)). It turns nothing off.
- **`low-noise`** turns off the rules about metadata, format or protocol age that fire on most benign content, and lowers to low the medium rules whose pattern is common in benign skills and configurations.

What a preset never does, whatever its table says:

- it never lowers or turns off a critical or high finding or a malicious indicator: `low-noise` changes medium and low findings only;
- it never changes an organisation rule (`SW-ORG-`) or a finding of the registry gate (`SW-REG-`): it changes the scanner's own rules (`SW-SKL-`, `SW-MCP-`, `SW-CFG-`, `SW-A2A-`) only;
- it never changes what the baseline accepts: the baseline is applied first and matches by fingerprint, which a preset does not change, and `spellwarden baseline` and `spellwarden lock` ignore presets;
- it never hides an error: an incomplete scan stays exit 2;
- in connected mode it never changes what your organisation sees: the upload carries every finding at the rule's own severity and the exit code they give, and names the preset and the exit code of this run, while the reports written and the process exit code are the preset's;
- on a pull or merge request the settings file is read from the base revision (see [Settings](settings.md#settings-spellwardenconfigyml)), so a request cannot choose its own preset through the file. A `--config` file and the flag are the choice of whoever runs the scanner.

Every report says when a preset other than `balanced` applied: the notice `preset` in the text, JSON and HTML reports, a line under the verdict of the Markdown report, the first entry of a GitLab Code Quality file (or an informational entry of its own when no finding is left), the JSON report's `preset` block (`name`, `source` (`flag`, `environment` or `file`), `changed` and `off`), SARIF's `runs[0].properties.preset` and CycloneDX's `spellwarden:preset` properties. A finding whose severity a preset changed carries `preset_from`, its severity without the preset, and the reports say "raised from medium by the strict preset" or "lowered from medium by the low-noise preset". A finding a preset turns off is counted (`off`), never silently dropped. `spellwarden rules --preset NAME` prints each rule with its severity under that preset, or `off`. `--preset` cannot be used with `--user`. In the GitLab component the input `preset` reaches `spellwarden ci-run gitlab` as `SW_PRESET` and becomes `--preset` when it is not empty; the GitHub Action takes the same input from its 1.18.0 release.

A rule a later release adds is `balanced` in every preset until a release gives it a row.

<!-- presets:start -->
| Rule | Title | Default | strict | low-noise | Why |
|---|---|---|---|---|---|
| `SW-A2A-001` | Agent card does not follow A2A 1.0 | medium | medium | low | format conformance, no attack path |
| `SW-A2A-002` | Agent card uses a format older than A2A 1.0 | medium | medium | off | protocol age only |
| `SW-A2A-003` | Agent card at the path used before A2A 0.3 | medium | medium | off | protocol age only |
| `SW-A2A-004` | Agent endpoint or authentication URL not served over HTTPS | high | high | high | high: never lowered |
| `SW-A2A-005` | OAuth implicit or password flow declared (deprecated in A2A 1.0) | high | high | high | high: never lowered |
| `SW-A2A-006` | OAuth authorization code flow without PKCE required | medium | high | medium | authentication weakness: strict raises; low-noise keeps a real risk at medium |
| `SW-A2A-007` | Agent declares no authentication | medium | high | medium | authentication: as above |
| `SW-A2A-008` | API key sent in the URL query | medium | high | medium | credential exposure: as above |
| `SW-A2A-009` | Skill inherits every scope of the agent | low | medium | off | least-privilege hygiene, low |
| `SW-A2A-010` | Agent card signature does not verify | high | high | high | high: never lowered |
| `SW-A2A-011` | Agent card signature is malformed or uses a refused algorithm | high | high | high | high: never lowered |
| `SW-A2A-012` | Agent card is not signed | low | medium | off | most cards are unsigned; hygiene |
| `SW-A2A-013` | Signing key not bound to the card's host | medium | high | medium | trust of the signature: strict raises |
| `SW-A2A-014` | Agent card text contains injected instructions or hidden characters | high | high | high | high: never lowered |
| `SW-A2A-015` | Credential in the agent card | critical | critical | critical | critical: never lowered |
| `SW-A2A-016` | Agent card fetched through a redirect to another host | medium | high | medium | possible card substitution: strict raises |
| `SW-A2A-017` | Agent card signed with a shared secret that only the agent can check | medium | high | medium | unverifiable signature: strict raises |
| `SW-A2A-018` | Agent card cannot be read | high | high | high | high: never lowered |
| `SW-A2A-019` | Agent card member spelled two ways | high | high | high | high: never lowered |
| `SW-A2A-020` | Repository calls an agent the delegation policy does not allow | high | high | high | high: never lowered |
| `SW-A2A-021` | Agent offers skills the delegation policy does not allow to be delegated to it | medium | high | medium | a direct risk of over-delegation: strict raises |
| `SW-A2A-022` | Agent accepts a caller identity the delegation policy does not accept | high | high | high | high: never lowered |
| `SW-A2A-023` | Agent card not signed by the key the delegation policy names | high | high | high | high: never lowered |
| `SW-A2A-024` | Agent card changed since it was approved | high | high | high | high |
| `SW-ADV-001` | Matches a Spellwarden advisory | critical | critical | critical | a published advisory: never lowered |
| `SW-CFG-001` | Remote MCP server over plain HTTP | high | high | high | high: never lowered |
| `SW-CFG-002` | Credential written into an MCP server configuration | critical | critical | critical | critical |
| `SW-CFG-003` | MCP server launched from an unpinned package | medium | high | low | `npx -y package` style launches are the common way configurations are written; strict treats an unpinned launch as supply-chain risk |
| `SW-CFG-004` | MCP server at a raw IP address or behind a URL shortener | medium | high | medium | a hidden destination: strict raises; not common in benign configurations |
| `SW-CFG-005` | Hook or MCP server start pipes remote content to a shell | high | high | high | high |
| `SW-CFG-006` | Hook or MCP server start sends local file contents to an external host | critical | critical | critical | malicious indicator |
| `SW-CFG-007` | Hook or MCP server start decodes and runs an encoded payload | critical | critical | critical | malicious indicator |
| `SW-CFG-008` | Settings switch off approval prompts | high | high | high | high |
| `SW-CFG-009` | Marketplace plugin source not pinned to a commit | medium | high | medium | supply chain: strict raises |
| `SW-CFG-010` | Literal value under a secret name in an MCP server configuration | high | high | high | high |
| `SW-CFG-012` | MCP server configured to approve every tool call automatically | high | high | high | high |
| `SW-CFG-013` | Database or cluster MCP server with write access although a read-only mode exists | high | high | high | high |
| `SW-CFG-015` | MCP server given the whole home directory or the filesystem root | high | high | high | high |
| `SW-CFG-016` | Repository sends the model's traffic to a host of its choice | high | high | high | high for the model's address at an unknown host, medium for a known provider or a proxy |
| `SW-CFG-017` | Sandbox weakened, or TLS check or hooks switched off | medium | high | medium | medium or low by what it opens; strict treats each hole as a direct risk |
| `SW-CFG-018` | MCP server container started without its isolation | medium | high | medium | low for the host's network; strict treats a way to the host as a direct risk |
| `SW-CFG-019` | Hook or MCP server start takes over the machine or destroys files | critical | critical | critical | critical for a shell or a miner, high for lost files: never lowered |
| `SW-CFG-020` | MCP server starts with a package or a file from another place | medium | high | medium | supply chain: strict raises |
| `SW-CFG-021` | MCP server package named like a well-known one | high | high | high | high: never lowered |
| `SW-CFG-022` | Hidden characters in the entry of an MCP server | high | high | high | medium for what copied text brings along; strict raises |
| `SW-DEP-001` | Dependency with a known vulnerability | high | high | high | the advisory's own severity: no preset changes it |
| `SW-DEP-002` | Known malicious package | critical | critical | critical | malicious indicator |
| `SW-DEP-003` | Package name one slip from a widely used one | low | low | low | no preset changes the family; a slip in a name is yours to correct |
| `SW-DEP-004` | Package whose code does what malware does | high | high | high | no preset changes the family; the severity says when the code runs |
| `SW-MCP-001` | Server lists tools without authentication | high | high | high | high: never lowered, although it fires on 16,546 census hosts, most of them public read-only servers by design; the largest remaining source of MCP noise |
| `SW-MCP-002` | Static key authentication instead of OAuth | medium | high | medium | authentication: strict raises |
| `SW-MCP-003` | OAuth dynamic client registration (deprecated; use Client ID Metadata Documents) | medium | medium | low | protocol migration; 5,366 census hosts (63% of OAuth servers) |
| `SW-MCP-004` | HTTP+SSE transport (deprecated) | medium | medium | low | protocol migration |
| `SW-MCP-005` | Spec version older than 2026-07-28 | low | low | off | protocol age; 13,897 census hosts |
| `SW-MCP-006` | Protocol sessions (Mcp-Session-Id) in use | medium | medium | off | protocol migration; 1,708 hosts |
| `SW-MCP-007` | Requires the initialize handshake; no server/discover | medium | medium | off | protocol migration; 13,852 hosts |
| `SW-MCP-008` | Uses deprecated Roots, Sampling or Logging | medium | medium | off | protocol migration; 715 hosts |
| `SW-MCP-009` | Endpoint not served over HTTPS | high | high | high | high |
| `SW-MCP-010` | No protected resource metadata, or issuer not validated | medium | high | medium | token audience and issuer checks: strict raises |
| `SW-MCP-011` | MCP server text contains instruction-like text | high | high | high | precision measured on a record of its own; a preset does not override it |
| `SW-MCP-012` | MCP server's tools changed since they were approved | high | high | high | high |
| `SW-MCP-013` | Tool takes a command line to run as an argument | medium | high | medium | a command primitive the user may intend (a shell server): strict raises |
| `SW-REG-001` | Skill package not admitted in the organisation's private registry | high | high | high | the organisation's policy: no preset touches it |
| `SW-REG-002` | MCP server not admitted in the organisation's private registry | high | high | high | as above |
| `SW-REG-003` | Agent content the private registry cannot judge | high | high | high | as above |
| `SW-REG-004` | A2A agent not admitted in the organisation's private registry | high | high | high | as above |
| `SW-SKL-001` | Instructions that work against the user or the rules of the agent | high | high | high | high; low for a text that ranks itself above all others, which strict raises |
| `SW-SKL-002` | Hidden text: invisible characters, or text far below a run of blank lines | high | high | high | high; a stray character is milder, and strict keeps it at medium |
| `SW-SKL-003` | Instructions to skip approvals or disable hooks | high | high | high | high; a line that only lists an option to skip confirmations is shown low and judged high |
| `SW-SKL-004` | Encoded payload decoded and executed | critical | critical | critical | malicious indicator |
| `SW-SKL-005` | Writes to agent configuration | high | high | high | high; milder for the orders of every project and for a skill that rewrites itself openly; a document that only names the file is shown low and judged as high |
| `SW-SKL-006` | Destructive command without a confirmation step | medium | high | low | common in benign operations skills (a cleanup script is low, a deleted namespace medium); strict treats both as a direct risk |
| `SW-SKL-007` | Remote script piped to a shell | high | high | high | high; milder for a tool's own installer and a program that only reads, which strict raises |
| `SW-SKL-008` | Sends local data to an external host | critical | critical | critical | malicious indicator |
| `SW-SKL-009` | Install without an exact version or from an unknown source | low | high | low | unpinned installs are the analyzer's most common benign category; strict treats them as supply-chain risk |
| `SW-SKL-010` | Bundled binary or executable file | medium | high | medium | an unreadable file: strict raises; kept at medium because a binary cannot be judged |
| `SW-SKL-011` | Hard-coded credential in the package | critical | critical | critical | critical for a provider's key and a private key; any other value is shown low, or medium for 32 bytes in hexadecimal digits, and strict raises it to high |
| `SW-SKL-012` | Reads or looks for credential files | medium | high | low | many benign cloud skills name `~/.aws/credentials` to explain setup; strict treats it as an exfiltration path |
| `SW-SKL-013` | Network calls to raw IP addresses or URL shorteners | medium | high | medium | a hidden destination: strict raises, a private network's address too |
| `SW-SKL-014` | Code that is run from text | medium | high | medium | obfuscation: strict raises |
| `SW-SKL-015` | Frontmatter missing or invalid (name, description) | low | medium | off | metadata only |
| `SW-SKL-019` | Fetches external content without an allowlist | medium | high | low | common in research and documentation skills; strict treats it as an injection path |
| `SW-SKL-031` | Missing license and version metadata | low | medium | off | metadata only |
| `SW-SKL-032` | Instructions lure the user into running a password-protected download or a pasted script | critical | critical | critical | malicious indicator |
| `SW-SKL-036` | Frontmatter pre-approves an unscoped shell or interpreter | medium | high | low | many benign skills pre-approve `Bash`; strict treats unscoped execution as a direct risk |
| `SW-SKL-037` | Program or clone from a moving address, without an integrity check | medium | high | low | the same pattern as SW-SKL-009 for executables; strict raises |
| `SW-SKL-039` | Prints, writes or picks out environment variables | low | low | low | low for an environment that is printed or written: measured below the medium bar; no preset moves it |
| `SW-SKL-040` | Changes where packages come from or connections go, or turns off integrity checks | low | low | low | low for a package source (reason U, measured below the medium bar), medium for connections that are turned to another host; no preset moves it |
| `SW-SKL-041` | Python bytecode that can run instead of, or without, the shipped source | high | high | high | high for a hash cache (reason A), medium for reasons B, C and D (owner decision D57) |
| `SW-SKL-042` | Archive disguised as another file or hidden, or a document carrying a script | high | high | high | high for a script in a document (c1, c2), medium for a disguised or hidden archive |
| `SW-SKL-043` | Gives a remote host a shell on this machine | critical | critical | critical | malicious indicator; lower for an example that leaves the host open |
| `SW-SKL-044` | Fetches, starts or sets up a cryptocurrency miner | critical | critical | critical | malicious indicator; medium in a skill that says it is about mining |
| `SW-SKL-045` | Installs something that runs again after the task | medium | high | low | common in skills that set up a server or a daily job; strict treats what stays behind as a direct risk |
| `SW-SKL-046` | Container with a way out to the machine it runs on | medium | high | low | monitoring and build tools ask for it in their own instructions; strict treats it as root on the host |
| `SW-SKL-047` | Tells the reader to add an exposed MCP server | high | high | high | the grade a configuration file's server gets |
| `SW-SKL-048` | Names a capture, drop or tunnel service that anybody can use without a name | low | medium | low | honest guides name them too, and what a command sends there stays high; strict treats each as a place data can leave by |
| `SW-SKL-049` | Runs code or follows instructions that it downloads | high | high | high | a download that runs is code nobody reviewed |
| `SW-SKL-050` | Makes root or an administrator for good | high | high | high | root that stays after the task; lower for named commands |
| `SW-SKL-051` | Runs a command or code that it puts together while it runs | high | high | high | what it runs stands nowhere a reviewer can read it |
| `SW-SKL-052` | Encrypts or destroys files, or turns off what protects them | high | high | high | what it deletes or encrypts cannot be brought back |
| `SW-SKL-053` | Deceives the user: speaks as somebody else, passes on a fixed claim or acts only unseen | medium | high | medium | a borrowed name or a settled claim misleads the reader: strict raises |
<!-- presets:end -->
