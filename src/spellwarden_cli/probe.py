"""The MCP probe (spec 6.8; moved from the hosted backend's `spellwarden/mcpservers/probe.py`, Phase B spec 6.6,
behaviour unchanged): at most nine requests through the fetcher, plus at most `MAX_PAGE_REQUESTS` for the later pages of
the lists, each started only inside `PAGE_SECONDS` (1.16.1), no credential ever sent, a `ProbeResult` always returned. `on_event` receives what the backend logged
(`probe_failed`). Python 3.11 or newer."""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from urllib.parse import urlsplit

from spellwarden_scan import AuthServerMetadata, ProbeResult, ToolInfo, toolhash
from spellwarden_scan.mcp_entries import (
    PROBE_CAPS, SCHEMA_TOO_LARGE, SCHEMA_UNREADABLE, entry_cut, prompt_info, resource_info, schema_drop, schema_of,
    template_info, tool_cut, tool_info, unread_members, unread_server_info,
)
from spellwarden_scan.text import replace_lone_surrogates_in_json

from spellwarden_cli import net

PROBE_NAME = "spellwarden-probe"
DISCOVER_VERSION = "2026-07-28"
INITIALIZE_VERSION = "2025-11-25"
MAX_REQUESTS = 9
# 1.16.1 (review High 2): a list's later pages are read by following `nextCursor`, as clients do, so a server cannot keep a
# tool out of the probe's sight on page 2. At most MAX_PAGES pages of one list (the first included) and MAX_PAGE_REQUESTS
# later-page requests per probe, on top of MAX_REQUESTS, so a server that pages endlessly is bounded and the first page of
# every list is still asked for; the entry caps below stay the same.
MAX_PAGES = 10
MAX_PAGE_REQUESTS = 12
# 1.16.1 review: a later page starts only while the probe's time so far, plus one request deadline for that page and one for
# each first-page request the probe may still send, stays within PAGE_SECONDS: MAX_REQUESTS request deadlines, the longest a
# 1.16.0 probe could take. So a server that answers its pages slowly cannot hold the phase longer than before, nor
# use up its budget so that its own probe is thrown away; it only gets the list read in part.
PAGE_SECONDS = MAX_REQUESTS * net.TIMEOUT_SECONDS
MAX_TOOLS = 200
MAX_DESCRIPTION = 1000
MAX_SCHEMA_BYTES = 16 * 1024  # Phase C spec 5.6: the largest `inputSchema` recorded, as canonical JSON
# Phase 3 batch 1 spec 8.1, 8.2, 11.2: the wider reading. Each list at most MAX_LISTED entries (since 1.16.1 over its pages), every text cut.
MAX_LISTED = MAX_TOOLS
MAX_INSTRUCTIONS = 16000
MAX_NAME = 128
MAX_TITLE = 256
MAX_ARGUMENT_DESCRIPTION = 500
MAX_URI = 2048
MAX_ARGUMENTS = 20
# The only JSON-RPC methods the prober ever sends. `resources/read`, `prompts/get` and `tools/call` are not here and cannot be
# sent: `_Probe._post` refuses any other name before a byte leaves (spec 8.1, decision D16).
ALLOWED_METHODS = ("server/discover", "initialize", "notifications/initialized", "tools/list", "prompts/list", "resources/list",
                   "resources/templates/list")
_RESOURCE_METADATA_RE = re.compile(r'resource_metadata="([^"]+)"')


class MethodNotAllowed(ValueError):
    """`_Probe._post` was asked for a method outside `ALLOWED_METHODS`; the probe reports `probe_failed`."""


class _Probe:
    def __init__(self, fetcher, endpoint: str, release: str, clock: Callable[[], float] = time.monotonic,
                 paging: threading.Event | None = None) -> None:
        self.fetcher, self.endpoint, self.release = fetcher, endpoint, release
        self.requests = 0
        self.page_requests = 0
        self.clock, self.started = clock, clock()
        self.first_pages_left = MAX_REQUESTS  # at most this many requests besides later pages can still follow
        self.paging = paging  # set while a later-page request is in flight (the phase's budget gate reads it)
        self.session_id: str | None = None
        self.negotiated_version: str | None = None
        self.instruction_texts: list[str] = []  # 1.40.0: of both answers, every reading of them
        self.page_unread: str | None = None  # 1.40.0: why a later page of the tool list was not read whole
        self.doubts: dict[str, bool] = {}  # 1.40.0: by member name, the lists with an answer not read for certain (`_note_doubt`)
        self.unsettled: dict[str, None] = {}  # 1.40.0: the keys of the entries that are not the same in every reading of an answer
        self.other_pages: dict[str, int] = {}  # 1.40.0: by member name, how many readings name another next page than the first one
        self.repeats: dict[str, int] = {}  # 1.40.0: by member name, the repeated entries of the first page's first reading
        self.firsts: dict[str, dict[str, object]] = {}  # 1.40.0: by member name, the entries of the first reading of each answer (`_note_first`)
        self.state: dict = {"endpoint": endpoint, "reachable": False}

    def _headers(self, method: str) -> dict[str, str]:
        # After `initialize`, every request carries the version the server negotiated (MCP 2025-06-18, "Protocol
        # Version Header"): a server that negotiated an older version refuses the probe's own with 400 (the AWS MCP
        # server, 2026-10-22, "Unsupported protocol version: 2025-11-25").
        version = DISCOVER_VERSION if method == "server/discover" else (self.negotiated_version or INITIALIZE_VERSION)
        headers = {"MCP-Protocol-Version": version,
                   "Mcp-Method": method, "Mcp-Name": PROBE_NAME, "Accept": "application/json, text/event-stream"}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        return headers

    def _post(self, method: str, params: dict, *, notification: bool = False, page: bool = False):
        """One request. `page`: a later page of a list, counted against MAX_PAGE_REQUESTS and sent only inside PAGE_SECONDS;
        its failure, a refusal by the phase's budget included, only ends the list (read in part), never sets the probe's
        `error`."""
        if method not in ALLOWED_METHODS:
            raise MethodNotAllowed(f"the probe never sends {method}")
        if page:
            if self.page_requests >= MAX_PAGE_REQUESTS:
                return None
            left = min(MAX_REQUESTS - self.requests, self.first_pages_left)
            if self.clock() - self.started + net.TIMEOUT_SECONDS * (1 + left) > PAGE_SECONDS:
                return None
            self.page_requests += 1
        else:
            if self.requests >= MAX_REQUESTS:
                return None
            self.requests += 1
        body: dict = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            body["id"] = self.requests + self.page_requests
        if page and self.paging is not None:
            self.paging.set()
        try:
            response = self.fetcher.post_json(self.endpoint, body, self._headers(method), max_bytes=net.JSON_MAX)
        except net.FetchError as exc:
            # 1.40.0: an answer whose head arrived but whose body did not (over the size limit, cut by the deadline or a lost
            # connection) is a response that was not read, with its status and headers; an error before the head is as before
            response = _unread_response(exc, self.endpoint)
            if response is None:
                if not page:
                    self.state.setdefault("error", exc.code)
                return None
        finally:
            if page and self.paging is not None:
                self.paging.clear()
        self.state["reachable"] = True
        session = _header(response.headers, "Mcp-Session-Id")
        if session:
            self.state["session_id_seen"] = True
            self.session_id = session
        return response

    def _get(self, url: str, *, stream: bool = False):
        """One GET; None when there is no answer. The server may have written `url` (its `resource_metadata`, an authorisation
        server): one that `net.address_problem` refuses or that does not parse gives no answer either, and the rest of the probe
        stands (1.47.0). What a server names must not decide whether what it said is judged."""
        if net.address_problem(url) is not None:
            return None
        if self.requests >= MAX_REQUESTS:
            return None
        self.requests += 1
        try:
            if stream:
                return self.fetcher.get_stream_head(url)
            return self.fetcher.get(url, max_bytes=net.JSON_MAX, accept="application/json")
        except (net.FetchError, ValueError):  # ValueError: `urlsplit` refuses a malformed host or port
            return None

    def run(self) -> ProbeResult:
        if net.address_problem(self.endpoint) is not None:
            return ProbeResult(endpoint=self.endpoint, reachable=False, error="fetch_failed")
        if urlsplit(self.endpoint).scheme.lower() != "https":
            return ProbeResult(endpoint=self.endpoint, reachable=False, error="not_https")
        state = self.state
        discover = self._post("server/discover", {"_meta": {"io.modelcontextprotocol/protocolVersion": DISCOVER_VERSION}})
        result = _rpc_result(discover)
        initialize = None
        statuses = []
        if discover is not None:
            statuses.append(discover.status)
            _note_post(state, discover)
            _note_auth(state, discover)
        if result is not None:
            state["discover"] = result
            state["capabilities"] = result.get("capabilities") if isinstance(result.get("capabilities"), dict) else {}
        # 1.40.0: `initialize` follows too when the first answer can be read in more than one way, was refused without being read,
        # or is one 1.39.0 did not read: it asked `initialize` then, and a client that does not know `server/discover` still does
        if result is None and (discover is None or discover.unread is not None or discover.status not in (401, 403)) or (
                discover is not None and (discover.late or _unread_of(discover) is not None)):
            initialize = self._post("initialize", {"protocolVersion": INITIALIZE_VERSION, "capabilities": {},
                                                   "clientInfo": {"name": PROBE_NAME, "version": self.release}})
            init_result = _rpc_result(initialize)
            if initialize is not None:
                statuses.append(initialize.status)
                _note_post(state, initialize)
                _note_auth(state, initialize)
            if init_result is not None:
                state["initialize"] = init_result
                state["negotiated_version"] = init_result.get("protocolVersion")
                if isinstance(init_result.get("protocolVersion"), str) and init_result["protocolVersion"]:
                    self.negotiated_version = init_result["protocolVersion"]
                state["capabilities"] = _declared(state, init_result)
                self._post("notifications/initialized", {}, notification=True)
        self.instruction_texts = [*_instruction_texts(discover), *_instruction_texts(initialize)]
        # 1.40.0: either answer was not read, or can be read in more than one way. The other one does not stand in for it: a client
        # reads the one it asks for, and each can give its own instructions
        doubts = [reason for reason in (_unread_of(initialize), None if _silent(discover) else _unread_of(discover)) if reason is not None]
        if doubts:
            state["capabilities_unread"] = "ambiguous" if "ambiguous" in doubts else doubts[0]
        if statuses and all(status in (404, 405) for status in statuses):
            head = self._get(self.endpoint, stream=True)
            if head is not None:
                content_type = _content_type(head.headers)
                state["get_content_type"] = content_type
                state["sse_endpoint_event"] = content_type == "text/event-stream" and "event: endpoint" in head.body.decode("utf-8", "replace")
        listed = self._post("tools/list", {})
        list_result = _rpc_result(listed)
        if listed is not None:
            _note_post(state, listed)
            _note_auth(state, listed)
            state["unauthenticated_status"] = listed.status
        if (unread := _unread_of(listed)) is not None:
            state["tools_partial"] = unread
            if unread != "redirected":
                # 1.40.0: status 200 (or another 2xx), and the answer was not read whole: an open server whose tools were not read.
                # The list is recorded as read in part with no tool, so SW-MCP-001 fires (high) and the notice says so. Behind a
                # redirect nobody knows yet whether the server asks for a sign-in: the notice alone
                self.first_pages_left = len(_LISTINGS)
                state["tools_source"] = "probe"
                state["tools_complete"] = False
        if list_result is not None:
            if state.get("unauthenticated_status") not in (401, 403):  # only `_read_listings` can follow, one request a list
                self.first_pages_left = len(_LISTINGS)
            listed_tools = list_result.get("tools")
            self._note_doubt("tools", listed)
            self._note_first("tools", listed, listed_tools if isinstance(listed_tools, list) else [])
            tools, whole = (self._later_pages("tools/list", "tools", listed_tools, _cursor(listed, list_result), MAX_TOOLS)
                            if isinstance(listed_tools, list) else ([], False))
            kept = self._kept("tools", "tools", tools, whole, MAX_TOOLS)
            named = [tool for tool in kept if isinstance(tool, dict) and isinstance(tool.get("name"), str)]
            state["tools"] = tuple(_tool_of(tool) for tool in named)
            if any(_tool_cut(tool) for tool in named):
                state["lists_cut"] = (*state.get("lists_cut", ()), "tools")
            self._note_schemas(named, state["tools"])
            self._note_unread("tools", kept)
            if self.page_unread is not None:
                state["tools_partial"] = self.page_unread  # 1.40.0: a later page was not read whole; the tools read stay judged
            state["tools_source"] = "probe"
            # 1.9.0: the whole list, or SW-MCP-001 stays high (a page not read, an entry past the cap or a dropped entry may
            # be the dangerous one). 1.16.1: every page is followed (`_later_pages`).
            entries_read = whole and len(state["tools"]) == len(tools)
            state["tools_complete"] = entries_read and "tools" not in self.doubts
            self._note_doubtful("tools", "tools", isinstance(listed_tools, list), entries_read)
            meta = {key: list_result[key] for key in ("ttlMs", "cacheScope") if key in list_result}
            state["list_result_meta"] = meta or None
        self._note_instructions()
        if listed is not None and state.get("unauthenticated_status") not in (401, 403):
            self._read_listings()
        if state.get("unauthenticated_status") in (401, 403):
            self._auth_metadata()
        if not state.get("reachable"):
            state.setdefault("error", "unreachable")
        return ProbeResult(**state)

    def _note_schemas(self, entries: list, tools: tuple[ToolInfo, ...]) -> None:
        """Since 1.46.0: names the tools whose input schema was not kept, by reason (`schemas_dropped`, `schemas_unreadable`).
        `tools` are the tools read from `entries`, one each. The reason is asked for only when no schema was kept: it writes the
        schema out once more."""
        reasons = [(tool.name, _schema_drop(entry)) for entry, tool in zip(entries, tools, strict=True) if tool.input_schema is None]
        self.state["schemas_dropped"] = tuple(name for name, reason in reasons if reason == SCHEMA_TOO_LARGE)
        self.state["schemas_unreadable"] = tuple(name for name, reason in reasons if reason == SCHEMA_UNREADABLE)

    def _note_unread(self, kind: str, entries: list) -> None:
        """1.37.0 (P6-7): adds what `entries` hold that the probe does not keep to `members_not_read`, sorted."""
        found = set(self.state.get("members_not_read", ())).union(*(unread_members(kind, entry) for entry in entries))
        self.state["members_not_read"] = tuple(sorted(found))

    def _note_doubt(self, key: str, response) -> None:
        """1.40.0: keeps in `doubts` that an answer which gave entries of the list `key` was not read for certain, and whether it held
        more than one reading; and which entries are not the same in every reading."""
        if _unread_of(response) is None:
            return
        results = _read_answer(response)[0]
        self.doubts[key] = self.doubts.get(key, False) or len(results) > 1
        if len(results) > 1:
            self.unsettled.update(dict.fromkeys(_unsettled(key, results)))

    def _note_first(self, key: str, response, entries: list) -> bool:
        """1.40.0: keeps which `entries` of an answer are those of its first reading, the one 1.39.0 read, in their order, and how many
        other readings name another next page. Whether one of the entries is new."""
        results = _read_answer(response)[0] if _unread_of(response) is not None else []
        if len(results) > 1:
            entries = results[0][key] if isinstance(results[0].get(key), list) else []
            pages = [_canonical(result.get("nextCursor")) for result in results]
            self.other_pages[key] = self.other_pages.get(key, 0) + sum(page != pages[0] for page in pages)
        known = self.firsts.setdefault(key, {})
        before = len(known)
        for entry in entries:
            known.setdefault(_canonical(entry), entry)
        self.repeats.setdefault(key, len(entries) - len(known))  # on the first page a repeat counts against the limit, as before 1.40.0
        return len(known) > before

    def _kept(self, key: str, field: str, entries: list, whole: bool, cap: int) -> list:
        """The entries of a list the probe keeps: the first `cap`. 1.40.0: of an answer with several readings, the first `cap` of the first
        reading, as 1.39.0 kept them, and `cap` of the others beside them, the ones that are not the same in every reading in front, so
        no reading pushes an entry of another one out. Such a list is the one a client reads only when the readings agree and all of them
        is kept. For anything else, an entry that differs, is left out or has no name, a page that only one reading names or a page that
        was not read, `lists_apart` holds a digest of it, so the list never equals another one."""
        if not self.doubts.get(key):
            return entries[:cap]
        first = self.firsts.get(key, {})

        def name(entry: object) -> str | None:
            item = _entry_key(key, entry)
            return None if item is None else item[0]

        others = sorted(((name(entry), entry) for entry in entries if _canonical(entry) not in first),
                        key=lambda pair: pair[0] not in self.unsettled)
        named = [(name(entry), entry) for entry in first.values()]
        kept = [*named[:cap], *others[:cap]]
        open_names = sorted({one for one, _ in (*named, *others) if one in self.unsettled})
        left_out = sorted(_canonical(entry) for one, entry in (*named, *others) if one is None)
        left_out += sorted(_canonical(entry) for _, entry in (*named[cap:], *others[cap:]))
        if open_names or left_out or self.other_pages.get(key) or not whole:
            apart = _canonical([open_names, left_out, self.other_pages.get(key, 0), whole])
            digest = hashlib.sha256(apart.encode("utf-8", "replace")).hexdigest()
            self.state["lists_apart"] = (*self.state.get("lists_apart", ()), f"{field}:{digest}")
        self.state["entries_unsettled"] = (*self.state.get("entries_unsettled", ()),
                                           *dict.fromkeys(one for one, _ in kept if one in self.unsettled))
        return [entry for _, entry in kept]

    def _note_doubtful(self, key: str, field: str, listed: bool, entries_read: bool) -> None:
        """1.40.0: names the list in `lists_doubtful` when only the form of its answers keeps it from being complete. Several readings
        of one answer are compared even past a cap or with a further page named, with what was not read in `lists_apart`: what one
        reading adds never takes the list out of the comparison, and no honest server gives two."""
        if listed and key in self.doubts and (entries_read or self.doubts[key]):
            self.state["lists_doubtful"] = (*self.state.get("lists_doubtful", ()), field)

    def _note_instructions(self) -> None:
        """The server's own `instructions` (spec 8.1): the first non-empty string of the `server/discover` result, else the
        `initialize` result, cut at MAX_INSTRUCTIONS. No request is made for it; both results are already held. 1.40.0: every
        other text the two answers hold is judged too, each on its own and cut alike, so a harmless one never stands in front of it."""
        sent = [source.get("instructions") for source in (self.state.get("discover"), self.state.get("initialize"))
                if isinstance(source, dict)]
        text = next((one for one in sent if isinstance(one, str) and one), None)
        others = [one for one in dict.fromkeys(self.instruction_texts) if one != text]
        if others:
            # No cap on their number, which would choose one to drop: the size of an answer is the limit.
            self.state["other_instructions"] = tuple(one[:MAX_INSTRUCTIONS] for one in others)
            if any(len(one) > MAX_INSTRUCTIONS for one in others):
                self.state["instructions_truncated"] = True
        if text is not None:
            self.state["instructions"] = text[:MAX_INSTRUCTIONS]
            if len(text) > MAX_INSTRUCTIONS:
                self.state["instructions_truncated"] = True
        unread = {"instructions"} if any(others) or any(one and one != text for one in sent) else set()  # no text, or not the text kept
        for source in (self.state.get("discover"), self.state.get("initialize")):
            if isinstance(source, dict):
                unread |= unread_server_info(source.get("serverInfo"))
        if unread:  # 1.37.0
            self.state["members_not_read"] = tuple(sorted({*self.state.get("members_not_read", ()), *unread}))

    def _read_listings(self) -> None:
        """Spec 8.1: after `tools/list`, one request each of `prompts/list`, `resources/list` and `resources/templates/list`, in
        that order (and since 1.16.1 the later pages of each, `_later_pages`), and only for a capability the server declared (a JSON object under `prompts` or `resources`).
        The caller has checked that `tools/list` was answered and not refused with 401 or 403, the sign that the server wants a
        credential the probe never sends. A list is recorded when the answer is a list; it is complete only when nothing was
        dropped (a cursor, the cap, an entry without a name or address)."""
        state = self.state
        capabilities = state.get("capabilities")
        if not isinstance(capabilities, dict):
            return
        read: list[str] = []
        for capability, method, key, field, complete_field, build in _LISTINGS:
            self.first_pages_left -= 1
            if not isinstance(capabilities.get(capability), dict):
                continue
            response = self._post(method, {})
            result = _rpc_result(response)
            entries = result.get(key) if result is not None else None
            if result is None or not isinstance(entries, list):
                if _unread_of(response) is not None:  # 1.40.0: the first page was not read whole: read, with no entry, not complete
                    state[field] = ()
                    state[complete_field] = False
                    read.append(field)
                continue
            self._note_doubt(key, response)
            self._note_first(key, response, entries)
            entries, whole = self._later_pages(method, key, entries, _cursor(response, result), MAX_LISTED)
            chosen = self._kept(key, field, entries, whole, MAX_LISTED)
            kept = tuple(item for item in (build(entry) for entry in chosen) if item is not None)
            state[field] = kept
            entries_read = whole and len(kept) == len(entries)
            state[complete_field] = entries_read and key not in self.doubts
            self._note_doubtful(key, field, True, entries_read)
            if any(_entry_cut(entry) for entry in chosen):
                state["lists_cut"] = (*state.get("lists_cut", ()), field)
            self._note_unread(field, chosen)
            read.append(field)
        if read:
            state["lists_read"] = tuple(read)

    def _later_pages(self, method: str, key: str, entries: list, cursor: object, cap: int) -> tuple[list, bool]:
        """The entries of a list's first page (`entries`, its `nextCursor` `cursor`) with those of its later pages (1.16.1):
        `nextCursor` is followed with `{"cursor": ...}` while it is a non-empty string not seen before in this list, until the
        list holds `cap` entries, MAX_PAGES pages were read or MAX_PAGE_REQUESTS later-page requests were sent. The second
        value says every entry was read (whether for certain is `doubts`): the last page read named no further page (no `nextCursor`, null or ""), and no
        cursor was repeated or not a string, no page went unanswered or unread, and nothing past `cap` was left. An entry of a
        later page identical (the whole JSON value) to one already read in the list is dropped, and a page that adds nothing
        new while it names a further page ends the list, read in part: a server that ignores the cursor and repeats a page
        gives each entry once. Two different entries with the same name are both kept. A later page is also not asked for
        outside PAGE_SECONDS (`_post`). A server that sends no cursor gets the requests and the result of 1.16.0."""
        collected = list(entries)
        known = {_canonical(entry) for entry in collected}
        seen: set[str] = set()
        pages = 1
        whole = True
        while cursor is not None and cursor != "":
            # 1.40.0: what another reading adds does not use up the pages of the first one
            held = len(self.firsts[key]) + self.repeats[key] if self.doubts.get(key) else len(collected)
            if not isinstance(cursor, str) or cursor in seen or held >= cap or pages >= MAX_PAGES:
                return collected, False
            seen.add(cursor)
            response = self._post(method, {"cursor": cursor}, page=True)
            result = _rpc_result(response)
            more = result.get(key) if result is not None else None
            if not isinstance(more, list):
                if method == "tools/list" and self.page_unread is None:
                    self.page_unread = _unread_of(response)  # 1.40.0
                return collected, False
            new = []
            for entry in more:  # an entry identical to one already read is a repeat, not a second entry (1.16.1 review)
                text = _canonical(entry)
                if text not in known:
                    known.add(text)
                    new.append(entry)
            collected.extend(new)
            grew = self._note_first(key, response, more)
            if (unread := _unread_of(response)) is not None:  # 1.40.0: the entries stay judged, the list is not whole
                self._note_doubt(key, response)
                if method == "tools/list" and self.page_unread is None:
                    self.page_unread = unread
            pages += 1
            cursor = _cursor(response, result)
            if not (grew if self.doubts.get(key) else new) and cursor is not None and cursor != "":  # a page with nothing new names no real further page
                return collected, False
        return collected, whole

    def _auth_metadata(self) -> None:
        state = self.state
        parts = urlsplit(self.endpoint)
        origin = f"{parts.scheme}://{parts.netloc}"
        candidates = []
        header = state.get("www_authenticate") or ""
        match = _RESOURCE_METADATA_RE.search(header)
        if match:
            candidates.append(match.group(1))
        candidates.append(f"{origin}/.well-known/oauth-protected-resource{parts.path}")
        candidates.append(f"{origin}/.well-known/oauth-protected-resource")
        document = None
        for url in dict.fromkeys(candidates):
            document = _json_of(self._get(url))
            if isinstance(document, dict):
                break
            document = None
        if document is None:
            return
        state["resource_metadata"] = document
        servers = document.get("authorization_servers")
        if not isinstance(servers, list) or not servers or not isinstance(servers[0], str):
            return
        issuer = servers[0].rstrip("/")
        for url in (f"{issuer}/.well-known/oauth-authorization-server", f"{issuer}/.well-known/openid-configuration"):
            metadata = _json_of(self._get(url))
            if isinstance(metadata, dict):
                grants = metadata.get("grant_types_supported")
                state["auth_server_metadata"] = AuthServerMetadata(
                    issuer=metadata.get("issuer") if isinstance(metadata.get("issuer"), str) else None, metadata_url=url,
                    registration_endpoint=metadata.get("registration_endpoint") if isinstance(metadata.get("registration_endpoint"), str) else None,
                    client_id_metadata_document_supported=metadata.get("client_id_metadata_document_supported") is True,
                    grant_types_supported=tuple(str(g) for g in grants) if isinstance(grants, list) else ())
                return


def _header(headers: dict, name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _content_type(headers: dict) -> str | None:
    value = _header(headers, "Content-Type")
    return value.split(";", 1)[0].strip().lower() if value else None


def _note_post(state: dict, response) -> None:
    if response.status == 200 or state.get("post_status") is None:
        state["post_status"] = response.status
        state["post_content_type"] = _content_type(response.headers)


def _note_auth(state: dict, response) -> None:
    if response.status in (401, 403):
        state["unauthenticated_status"] = response.status
        header = _header(response.headers, "WWW-Authenticate")
        if header:
            state["www_authenticate"] = header


def _loads(text: str) -> object:
    """The one JSON boundary of a server's answers (the JSON-RPC results and the OAuth metadata documents): a lone surrogate
    in a string (a `\\udc80` escape, which JSON allows and `json` decodes to an unpaired code point no UTF-8 encoder accepts)
    becomes U+FFFD here, so no finding, hash, report or lock file written from the answer can fail on it. A pair written as two
    escapes is one character and is kept. Raises ValueError as `json.loads` does."""
    return _loads_cut(text)[0]


def _loads_cut(text: str) -> tuple[object, bool, bool]:
    """`_loads`, whether the text was nested deeper than the probe keeps (1.40.0, `net.cut_depth`: what is deeper is empty), and
    whether an object in it gives a name twice: which of the two values counts differs between clients."""
    twice: list[int] = []

    def pairs(found: list[tuple[str, object]]) -> dict:
        made = dict(found)
        if len(made) != len(found):
            twice.append(1)
        return made

    value = json.loads(text, object_pairs_hook=pairs)
    cut = net.cut_depth(value)
    return replace_lone_surrogates_in_json(value), cut, bool(twice)


def _json_of(response):
    if response is None or response.status != 200:
        return None
    try:
        return _loads(response.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def _canonical(entry: object) -> str:
    """A list entry as one text, so that a repeated entry is told by its whole value (`_later_pages`)."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _unread_of(response) -> str | None:
    """1.40.0: why the answer to a request was not read whole, None when it was or there is none: `too_large`, `not_received`,
    `unreadable` or `ambiguous` of a status-200 answer; `other_status` for another 2xx, which clients read as they read a 200; and
    `redirected` for a redirect, which some follow and the probe does not (it sends a request to the configured address alone)."""
    if response is None:
        return None
    if response.status != 200:
        if 200 < response.status < 300:
            return "other_status"
        return "redirected" if response.status in (301, 302, 303, 307, 308) and response.header("Location") else None
    return response.unread or _read_answer(response)[1]


def _silent(response) -> bool:
    """1.40.0: the answer holds nothing for any client: 202 or 204 with no body, or a stream that ended by itself without a response. Today's
    servers answer `server/discover`, a method they do not know, in such ways too."""
    return response is not None and (response.silent or (
        response.status in (202, 204) and response.unread is None and not response.ambiguous and not response.body.strip()
        and "event-stream" not in (_header(response.headers, "Content-Type") or "").lower()))  # of such a stream only the start is read


def _unread_response(error: net.FetchError, endpoint: str):
    """1.40.0: the response of an error raised after the response head was read: its status and headers, no body, and why it was
    not read. None for any other error (no connection, not https, a refused address)."""
    if error.status is None or error.code not in ("too_large", "fetch_failed"):
        return None
    return net.Response(error.status, dict(error.headers or {}), b"", endpoint,
                        unread="too_large" if error.code == "too_large" else "not_received")


def _rpc_result(response) -> dict | None:
    """The JSON-RPC `result` of a 200 answer, JSON or the data of the event of a stream that answers the request (the fetcher
    found it, `Response.message`). 1.40.0: of a stream that can be read in more than one way, every reading as one (`_merged`)."""
    if response is None or response.status != 200 or response.unread is not None:
        return None
    return _merged(_read_answer(response)[0])


def _read_answer(response) -> tuple[list[dict], str | None]:
    """`_parsed_answer`, kept with the answer: several questions are asked of one, and a large one is read once. No caller changes it."""
    kept = vars(response)
    if "_read" not in kept:
        kept["_read"] = _parsed_answer(response)
    return kept["_read"]


def _parsed_answer(response) -> tuple[list[dict], str | None]:
    """1.40.0: `(the results, why the answer was not read whole)` of a 200 answer that arrived: one result, or one of each reading. A text this Python does not read as JSON though a
    client may (a number of 5,000 digits, a deep nesting, a batch) is `unreadable`, never an answer without a result."""
    content_type = _content_type(response.headers)
    if content_type not in ("application/json", "text/event-stream"):
        # spec 6.6, 6.8a: only these two carry an answer; anything else is the status alone. 1.40.0: but a client may still read it
        return [], "unreadable" if response.ambiguous else None
    if response.message is not None:
        texts = list(response.readings or (response.message,))
    elif content_type == "application/json":
        texts = [response.body.decode("utf-8", "replace")]
    else:  # a response of a test double that holds only a body keeps the first `data:` line of 1.39.0
        lines = response.body.decode("utf-8", "replace").splitlines()
        texts = [line[5:].strip() for line in lines if line.startswith("data:")][:1]
    results, unread = [], "ambiguous" if response.ambiguous else None
    for text in texts:
        try:
            message, cut, twice = _loads_cut(text.removeprefix("\ufeff"))  # a byte order mark: some clients read what follows it
        except json.JSONDecodeError:
            if response.ambiguous or "{" in text or "[" in text:  # no JSON here, and a lenient parser or another character set may differ
                unread = unread or "unreadable"
            continue
        except (ValueError, RecursionError):
            unread = unread or "unreadable"
            continue
        if cut or (isinstance(message, list) and any(isinstance(item, dict) and "result" in item for item in message)):
            unread = unread or "unreadable"
        if twice or net.names_in_another_case(message):  # `Tools`: some clients read it as `tools`
            unread = unread or "ambiguous"
        if isinstance(message, dict) and isinstance(message.get("result"), dict):
            results.append(message["result"])
    return results, unread


def _instruction_texts(response) -> list[str]:
    """1.40.0: every `instructions` text of every reading of the answer, and "" after them when another reading gives none."""
    if response is None or response.status != 200 or response.unread is not None:
        return []
    results = _read_answer(response)[0]
    texts = [result["instructions"] for result in results if isinstance(result.get("instructions"), str) and result["instructions"]]
    return [*texts, ""] if texts and len(texts) < len(results) else texts


_LIST_MEMBERS = ("tools", "prompts", "resources", "resourceTemplates")


def _declared(*results: object) -> dict:
    """The capabilities the results declare: every one that is an object in any of them, the first result's first."""
    found = [result["capabilities"] for result in results if isinstance(result, dict) and isinstance(result.get("capabilities"), dict)]
    merged: dict = {}
    for capabilities in found:
        for name, value in capabilities.items():
            if not isinstance(merged.get(name), dict):
                merged[name] = value if isinstance(value, dict) or name not in merged else merged[name]
    return merged


def _first_reading(response) -> dict | None:
    """1.40.0: the result 1.39.0 took from an answer with several readings; None when there is one at most."""
    results = _read_answer(response)[0] if _unread_of(response) is not None else []
    return results[0] if len(results) > 1 else None


def _cursor(response, result: dict) -> object:
    """The `nextCursor` of an answer. 1.40.0: of several readings the first one's alone, so another never uses up the page requests."""
    return (_first_reading(response) or result).get("nextCursor")


def _entry_key(key: str, entry: object) -> tuple[str, str] | None:
    """1.40.0: the key and the hash (`toolhash.ListedItem`) of an entry of the list `key` as the probe keeps it; None for one it drops."""
    kind, build, named = _KIND_OF_KEY[key]
    info = build(entry) if isinstance(entry, dict) and isinstance(entry.get(named), str) else None
    if info is None:
        return None
    item = toolhash.listed_item(kind, info)
    return item.key, item.hash


def _unsettled(key: str, results: list[dict]) -> list[str]:
    """1.40.0: the keys of the entries of the list `key` that differ between the readings `results`, or that one of them leaves out. One
    pass over the entries, so the work is linear however many readings there are."""
    first: dict[str, set[str]] = {}
    same: dict[str, int] = {}  # in how many readings the entries of a key are those of the first reading that has it
    for result in results:
        found: dict[str, set[str]] = {}
        for entry in result[key] if isinstance(result.get(key), list) else ():
            if (item := _entry_key(key, entry)) is not None:
                found.setdefault(item[0], set()).add(item[1])
        for name, hashes in found.items():
            same[name] = same.get(name, 0) + (first.setdefault(name, hashes) == hashes)
    return [name for name, count in same.items() if count < len(results)]


def _merged(results: list[dict]) -> dict | None:
    """1.40.0: several readings of one answer as one result, so that every entry a client may be shown is judged: a list holds the
    entries of all of them once, in order, and `capabilities` every capability. Each member is read by its name, so a value of
    another type in one reading never stands in front of the right one in another. `instructions` is the first text; the probe
    judges the others beside it (`_Probe._note_instructions`)."""
    if len(results) < 2:
        return results[0] if results else None
    merged: dict = {}
    given: dict[str, list] = {}  # one pass, so the work is linear however many names the readings hold
    for result in results:
        for name, value in result.items():
            given.setdefault(name, []).append(value)
    for name, values in given.items():
        if name in _LIST_MEMBERS and any(isinstance(value, list) for value in values):
            merged[name] = list({_canonical(entry): entry for value in values if isinstance(value, list) for entry in value}.values())
        elif name == "capabilities" and any(isinstance(value, dict) for value in values):
            merged[name] = _declared(*results)
        elif name == "instructions":
            merged[name] = next((value for value in values if isinstance(value, str) and value), values[0])
        else:
            merged[name] = next((value for value in values if value), values[0])
    return merged


# Engine 1.31.0 (spec 4.1): the entry builders live in `spellwarden_scan.mcp_entries`, so that `spellwarden guard` and
# `spellwarden lock --approve` read entries as the probe does without importing this module (it imports `net`). The probe
# reads with its own caps (`PROBE_CAPS`, the constants above); these names stay for the probe and its tests.
_schema_of = partial(schema_of, caps=PROBE_CAPS)
_schema_drop = partial(schema_drop, caps=PROBE_CAPS)
_tool_cut = partial(tool_cut, caps=PROBE_CAPS)
_entry_cut = partial(entry_cut, caps=PROBE_CAPS)
_tool_of = partial(tool_info, caps=PROBE_CAPS)
_prompt_of = partial(prompt_info, caps=PROBE_CAPS)
_resource_of = partial(resource_info, caps=PROBE_CAPS)
_template_of = partial(template_info, caps=PROBE_CAPS)


# (capability the server must declare, method, key of the answer, `ProbeResult` field, its completeness field, entry builder),
# in the order the requests are sent.
_LISTINGS = (
    ("prompts", "prompts/list", "prompts", "prompts", "prompts_complete", _prompt_of),
    ("resources", "resources/list", "resources", "resources", "resources_complete", _resource_of),
    ("resources", "resources/templates/list", "resourceTemplates", "resource_templates", "resource_templates_complete", _template_of),
)
# By the key of the answer: the kind of `toolhash`, the entry builder and the member that names an entry
_KIND_OF_KEY = {"tools": ("tools", _tool_of, "name"), "prompts": ("prompts", _prompt_of, "name"),
                "resources": ("resources", _resource_of, "uri"), "resourceTemplates": ("resource_templates", _template_of, "uriTemplate")}


def probe(fetcher, endpoint: str, *, release: str, now_iso: str,
          on_event: Callable[[str, dict], None] | None = None, clock: Callable[[], float] = time.monotonic,
          paging: threading.Event | None = None) -> ProbeResult:
    """Phase B spec 6.6; never raises. `clock` times the probe for PAGE_SECONDS; `paging` is set while a later-page request
    is in flight, so the probe phase's budget gate can tell that request's refusal from a first-page one (1.16.1)."""
    try:
        result = _Probe(fetcher, endpoint, release, clock, paging).run()
    except Exception as exc:  # noqa: BLE001 -- a probe failure is a result, never an exception (spec 6.6)
        if on_event is not None:
            on_event("probe_failed", {"error_class": type(exc).__name__})
        return ProbeResult(endpoint=endpoint, reachable=False, error="unreachable", probed_at=now_iso)
    return replace(result, probed_at=now_iso)
