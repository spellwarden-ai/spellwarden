# The code inside packages

Since 2.0.0. A lock file says which packages an installation fetches. It does not say what is in them, and a package nobody has reported yet has no record in a database of [known vulnerabilities](known-vulnerabilities.md).

```bash
spellwarden scan . --inspect-packages
```

With the option, the scanner fetches the npm and PyPI packages that your repository pins, compares each with the hash in your lock file, and reads what its code does when it is installed and when it starts. A package that does what malware does is SW-DEP-004, at the line that pins it, followed by the file inside the package:

```text
high SW-DEP-004 package-lock.json:7 (then npm:evil@1.0.0/install.js, line 1)
```

Nothing is installed, run or written to disk: an archive is read in memory.

## What it looks for

In what an installation runs (the install scripts of npm, `setup.py`, a build backend of the package's own, `.pth` files, and the files these start or import), at **high**:

- the machine's name, user or address, sent to another host
- a program started in a hidden window, or with an encoded command
- text that was fetched or unpacked, and then run
- code scrambled so that nobody can read it
- a service that takes data from anybody, such as a request catcher
- a key or credential that is sent away, a reverse shell, a miner, and the other behaviours of the [skill rules](rules.md)

In what runs when the package is imported or its command starts, and in files an installation reaches only over several steps, at **medium**. Other code of a package is not judged: a scan with this option does not say that a package is safe.

## How well it works

Measured once, with the rule finished, on packages it had not been tuned on:

| Set | Packages | Reported at high |
|---|---|---|
| Ordinary packages that public repositories pin | 589 | 1 (0.2%) |
| Malicious packages of PyPI | 333 | 262 (79%) |
| Malicious packages of npm | 400 | 186 (46.5%) |
| npm packages that an attacker took over | 100 | 68 (68%) |

The malicious ones come from Datadog's public collection. Of the 400 of npm, 179 have no install script, and what those do when a program calls them is mostly not reported.

## Which packages

- An entry of a lock file with a hash: `package-lock.json`, `yarn.lock` (version 1), `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, and `requirements.txt` with `--hash`.
- A package that an MCP server's launch line names with an exact version (`npx -y name@1.2.3`).

A package without a hash or an exact version is not fetched, because nobody can say that you get the same one. A package that comes from another registry is not asked for at the public one, so its name stays with you.

`pnpm-lock.yaml`, `requirements.txt` and a launch line do not say which registry a package comes from. By default those packages are not fetched either: the notice counts them. When all of them come from npm or PyPI, say so with `--assume-public-registry`:

```bash
spellwarden scan . --inspect-packages --assume-public-registry
```

A file that an installation runs is read whatever it is called. Compiled programs are not judged; when the installation starts one, the notice says so. Links inside a Python archive are not followed, which the notice says too.

Of a Python package the source archive and one wheel are read. When it has wheels for several systems, the notice says that the others were not read.

When the registry sends an archive with another hash than your lock file holds, it is not read, and the notice `package_hash_mismatch` says so.

## What it does on the network

Off by default, and there is no settings key for it. It is off on a pull or merge request from a fork or Dependabot (notice `packages_fork_disabled`). The scanner connects to `registry.npmjs.org`, `pypi.org` and `files.pythonhosted.org` and to nothing else, over `https`. They see your IP address and the names and versions you ask for, as they do when you install.

At most 1,000 packages a scan, 64 MiB an archive, 300 seconds for all of them and 15 seconds for the code of one. Those whose installation runs code come first, and since 2.3.0 those that only `--dependency-folders` finds come last. A package that was not read to its end is in the notice `package_not_inspected`, with the reason, and the report's block `inspected_packages` counts them. That never fails the build by itself, and it is no sign that the package is harmless.

## A name one slip from another

SW-DEP-003 (low) needs no option and no network. It reports a package name that is a slip of the hand away from one of the 5,000 most used of its registry: two neighbouring letters swapped (`reqeusts`), a letter doubled (`numpyy`), or one of a double letter left out (`expres`). It reads the install commands of skills and instruction files and the launch lines of MCP servers, and the manifests of the repository when `--osv`, `--osv-db` or `--inspect-packages` reads them.

It does not report a name with any other letter changed, added or missing: in 24,000 public skills each of the five such names was an honest package that the author meant.

Neither finding is uploaded in [connected mode](connected-mode.md); the notice `package_findings_not_uploaded` counts them.
