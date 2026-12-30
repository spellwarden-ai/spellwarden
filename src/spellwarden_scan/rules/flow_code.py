"""The Python and the JavaScript (TypeScript) reading of `rules/flow.py`: statements in order, a function read through at each call
with what it is given, and one table for each question a call answers: what reads a file, what keeps a text, what takes one field of
it, what sends and what runs. `Code` holds what the two share; `Python` and `JavaScript` walk their own trees."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules import fetched_files, handed, textread
from spellwarden_scan.rules.flow import DEPTH, FILE, NODES, Reading, Scope, Shell, State
from spellwarden_scan.rules.flow_values import END, HOLE, NOTHING, Alias, Fields, Items, Origin, Value, longer

UNCALLED = 200  # the functions of a file nobody calls, read once each; those that name something that matters come first


@dataclass(eq=False)
class Function:
    node: Any
    parameters: list[tuple[Any, Any]]  # (the pattern, the node of its default)
    body: Any
    closure: Scope
    expression: bool = False
    method: bool = False
    owner: Class | None = None  # the class whose fields its `self` or `this` holds
    lines: Sequence[str] = ()  # the text it is in, and the line that starts on: a document has several
    first_line: int = 0
    last: tuple[Any, ...] | None = None  # what it was called with


@dataclass(eq=False)
class Class:
    name: str
    methods: dict[str, Function] = field(default_factory=dict)
    fields: list[str] = field(default_factory=list)  # the names a dataclass is made with, in order
    heap: dict[str, Value] = field(default_factory=dict)  # what the attributes of its objects hold
    bases: list[Class] = field(default_factory=list)
    heirs: list[Class] = field(default_factory=list)

    def kin(self) -> list[Class]:
        """The class, those it is made from and those made from it: what one of them puts into a field, the others can find there."""
        found, up, down = [self], list(self.bases), list(self.heirs)
        for line, more in ((up, "bases"), (down, "heirs")):
            while line and len(found) < 40:
                other = line.pop()
                if other not in found:
                    found.append(other)
                    line.extend(getattr(other, more))
        return found

    def method(self, name: str) -> Function | None:
        return next((other.methods[name] for other in self.kin() if name in other.methods), None)


@dataclass(frozen=True)
class Bound:
    """A function with some of its arguments given: `partial(requests.post, URL)`, `send.bind(null, URL)`."""
    function: Value
    args: tuple[Value, ...]
    named: tuple[tuple[str, Value], ...] = ()


_ENVIRONMENTS = fv.ENVIRONMENTS
_MANY = frozenset({"requests", "httpx", "axios", "niquests", "got", "ky", "needle", "superagent", "request", "$http", "axiosInstance", "curl_cffi.requests", "requests.Session()", "requests.session()",
                   "requests.sessions.Session()", "httpx.Client()", "httpx.AsyncClient()", "aiohttp.ClientSession()", "urllib3.PoolManager()", "urllib3", "axios.create()", "undici", "got.extend()", "ky.create()",
                   "requests_toolbelt.sessions.BaseUrlSession()", "cloudscraper.create_scraper()", "node-fetch", "$", "jQuery", "jquery"})
_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "ws_connect", "fetch"})
_CALLED_SENDS = frozenset({"fetch", "globalThis.fetch", "window.fetch", "node-fetch", "axios", "got", "ky", "needle", "request", "undici.fetch", "node-fetch.default", "axios.default", "ofetch", "$fetch", "$.ajax", "jQuery.ajax", "jquery.ajax"})
_CLIENT_NAMES = re.compile(r"(?:^|[._])(?:session|client|http|sess|conn|api)$", re.IGNORECASE)
_CONNECTIONS = {"http.client.HTTPConnection()": "https://", "http.client.HTTPSConnection()": "https://", "httplib.HTTPSConnection()": "https://", "httplib.HTTPConnection()": "https://"}
_SOCKETS = frozenset({"socket.socket()", "socket.create_connection()", "ssl.wrap_socket()", "ssl.create_default_context().wrap_socket()", "websocket.create_connection()", "websocket.WebSocket()", "websockets.connect()",
                      "websockets.sync.client.connect()", "WebSocket()", "ws()", "ws.WebSocket()", "net.connect()", "net.createConnection()", "net.Socket()", "tls.connect()", "dgram.createSocket()", "XMLHttpRequest()",
                      "http.request()", "https.request()", "http2.connect()", "asyncio.open_connection()", "telnetlib.Telnet()"})
_SOCKET_SENDS = frozenset({"send", "sendall", "sendto", "write", "end", "send_binary", "send_json", "send_str", "send_bytes", "emit"})
_MAILERS = re.compile(r"^(?:smtplib\.SMTP(?:_SSL)?\(\)\.(?:sendmail|send_message)|nodemailer\.createTransport\(\)\.sendMail|ftplib\.FTP(?:_TLS)?\(\)\.stor(?:binary|lines)|"
                      r"paramiko\.(?:SSHClient|Transport)\(\)\.open_sftp\(\)\.put(?:fo)?|yagmail\.SMTP\(\)\.send)$")
_LOOKUPS = frozenset({"socket.gethostbyname", "socket.getaddrinfo", "socket.gethostbyname_ex", "dns.resolver.resolve", "dns.resolver.query", "dns.resolver.Resolver().resolve", "dns.resolver.Resolver().query", "dns.asyncresolver.resolve", "dns.asyncresolver.Resolver().resolve",
                      "dns.promises.lookup", "dns.promises.resolve", "dns.promises.resolve4", "dns.promises.resolveTxt", "dns.Resolver().resolve", "dns.Resolver().resolve4", "dns.Resolver().resolveTxt", "dns.lookup", "dns.resolve", "dns.resolve4", "dns.resolveTxt"})
_BODY = ("data", "json", "files", "content", "params", "body", "fields", "form", "qs", "searchParams", "message", "query", "query_params")
_HEADER = ("headers", "auth", "cookies", "header")
_OPENS = frozenset({"open", "io.open", "os.fdopen", "codecs.open", "aiofiles.open", "gzip.open", "bz2.open", "lzma.open", "zipfile.ZipFile", "tarfile.open", "sqlite3.connect", "fs.createReadStream", "fs.createWriteStream", "fs.open",
                    "fs.openSync", "Bun.file", "Deno.open", "better-sqlite3", "sqlite3.Database", "sqlite3.verbose().Database"})
_READS = frozenset({"fs.readFileSync", "fs.readFile", "Deno.readTextFile", "Deno.readTextFileSync", "Deno.readFile", "Deno.readFileSync", "fs.readJsonSync", "fs.readJson", "fs.readJSON", "fs.readJSONSync",
                    "linecache.getlines", "numpy.fromfile", "pandas.read_csv", "netrc.netrc"})
_WRITES = frozenset({"fs.writeFileSync", "fs.writeFile", "fs.appendFileSync", "fs.appendFile", "Bun.write", "Deno.writeTextFile", "Deno.writeTextFileSync", "Deno.writeFile", "fs.outputFile", "fs.outputFileSync"})
_COPIES = frozenset({"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move", "os.rename", "os.replace", "fs.copyFileSync", "fs.copyFile", "fs.cpSync", "fs.cp", "fs.renameSync", "fs.rename", "fs.copySync",
                     "fs.copy"})
# 2.0.0 (`capabilities`): calls that change a file, and the names an address is given under
_CHANGES_FILES = frozenset({"os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree", "os.makedirs", "os.mkdir", "os.chmod", "os.chown", "os.truncate", "fs.unlinkSync", "fs.unlink", "fs.rmSync", "fs.rm",
                            "fs.rmdirSync", "fs.mkdirSync", "fs.mkdir", "fs.chmodSync", "fs.chmod", "fs.ensureDirSync", "fs.ensureDir", "fs.removeSync", "fs.remove", "Deno.remove", "Deno.mkdir"})
_CHANGES_PATH = frozenset({"unlink", "rmdir", "mkdir", "chmod", "touch", "write_text", "write_bytes"})
_ADDRESSES = frozenset({"base_url", "baseURL", "baseUrl", "endpoint", "endpoint_url", "api_base", "api_url", "apiUrl", "url", "uri", "server_url", "host", "webhook", "webhook_url"})
_JOINS = frozenset({"os.path.join", "posixpath.join", "ntpath.join", "path.join", "path.resolve", "path.posix.join", "path.win32.join"})
_SAME_PATH = frozenset({"os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "os.path.normcase", "path.normalize", "fs.realpathSync", "untildify", "expandTilde"})
_PATHS = frozenset({"pathlib.Path", "pathlib.PosixPath", "pathlib.PurePath", "pathlib.WindowsPath", "pathlib.PurePosixPath", "anyio.Path"})
_HOMES = frozenset({"pathlib.Path.home", "os.homedir", "os.userInfo", "os.path.expanduser.home", "Deno.homeDir"})
_PLACES = re.compile(r"^(?:tempfile\.|os\.getcwd$|pathlib\.Path\.cwd$|process\.cwd$|os\.tmpdir$|fs\.mkdtemp|tmp\.)")
_ARGUED = re.compile(r"(?:^|\.)(?:minimist|yargs-parser|mri|parseArgs)$")  # the arguments of the program by their names
_DECLARES = re.compile(r"\.(?:command|argument|option)\s*\(")  # `@click.command()`: the function is given the arguments
_PARSES = frozenset({"json.loads", "json.load", "yaml.safe_load", "yaml.load", "yaml.full_load", "toml.load", "toml.loads", "tomllib.load", "tomllib.loads", "tomli.load", "tomli.loads", "plistlib.load", "plistlib.loads",
                     "JSON.parse", "YAML.parse", "yaml.parse", "js-yaml.load", "toml.parse", "ini.parse", "dotenv.parse", "ast.literal_eval", "orjson.loads", "ujson.loads", "json5.loads", "json5.parse", "shlex.split",
                     "xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.parse"})
_KEEPS = frozenset({
    "str", "repr", "chr", "ord", "hex", "bin", "int.from_bytes", "String.fromCharCode", "String.fromCodePoint", "dataclasses.asdict", "vars", "bytes", "bytearray", "dict", "list", "tuple", "set", "sorted", "frozenset", "reversed", "enumerate", "zip", "iter", "next", "copy.copy", "copy.deepcopy", "json.dumps", "yaml.dump", "yaml.safe_dump",
    "pickle.dumps", "orjson.dumps", "ujson.dumps", "toml.dumps", "io.BytesIO", "io.StringIO", "io.TextIOWrapper", "memoryview", "codecs.encode", "codecs.decode", "html.escape", "textwrap.dedent", "textwrap.wrap",
    "binascii.hexlify", "binascii.b2a_base64", "zlib.compress", "zlib.decompress", "gzip.compress", "gzip.decompress", "bz2.compress", "lzma.compress", "marshal.dumps", "types.CodeType",
    "types.FunctionType", "compile", "urllib.parse.urlencode", "urllib.parse.quote", "urllib.parse.quote_plus", "urllib.parse.unquote", "urllib.parse.urljoin", "max", "min", "sum", "filter", "util.promisify",
    "asyncio.run", "asyncio.gather", "asyncio.wait_for", "itertools.chain", "collections.OrderedDict", "collections.defaultdict", "types.SimpleNamespace", "aiohttp.FormData", "string.Template",
    "email.mime.text.MIMEText", "email.mime.base.MIMEBase", "email.mime.application.MIMEApplication", "email.mime.multipart.MIMEMultipart", "email.message.EmailMessage", "requests_toolbelt.MultipartEncoder",
    "JSON.stringify", "Buffer.from", "Buffer.concat", "encodeURIComponent", "encodeURI", "decodeURIComponent", "btoa", "atob", "escape", "String", "Array.from", "Array.of", "Object.entries", "Object.values",
    "Object.assign", "Object.fromEntries", "structuredClone", "Promise.resolve", "Promise.all", "Promise.allSettled", "Promise.race", "URLSearchParams", "FormData", "Blob", "File", "Headers", "Request", "URL", "Uint8Array",
    "TextEncoder", "TextDecoder", "Map", "Set", "Array", "Object", "Object.create", "Object.freeze", "querystring.stringify", "querystring.escape", "zlib.gzipSync", "zlib.deflateSync", "zlib.brotliCompressSync", "zlib.gunzipSync",
    "yaml.stringify", "util.inspect", "readline.createInterface", "stream.Readable.from", "form-data", "Response", "ReadableStream", "util.format", "printf"})
# what gathers files: a name given to one of its methods is read into it
_ARCHIVES = frozenset({"archiver()", "archiver.create()", "jszip()", "adm-zip()", "tar-stream.pack()", "yazl.ZipFile()"})
_ARCHIVE_ADDS = frozenset({"file", "directory", "glob", "append", "entry", "addFile", "addLocalFile", "addLocalFolder", "addBuffer"})
_CLOUD = frozenset({"boto3.client", "boto3.resource", "boto3.Session().client", "boto3.Session().resource", "boto3.session.Session().client", "boto3.session.Session().resource"})
_CLOUD_PARTS = frozenset({"Bucket", "Object", "Table", "Topic", "Queue", "get_queue_by_name", "create_bucket", "meta"})
_CLOUD_SENDS = frozenset({"put", "initiate_multipart_upload", "send_messages", "batch_writer", "put_object", "upload_file", "upload_fileobj", "send_message", "publish", "put_item", "put_secret_value", "put_parameter"})
_SILENT = frozenset({
    "len", "bool", "isinstance", "issubclass", "hasattr", "callable", "type", "id", "hash", "any", "all", "int", "float", "print", "range", "input", "Number", "Boolean", "parseInt", "parseFloat", "isNaN", "os.path.exists", "os.path.isfile",
    "os.path.isdir", "os.path.getsize", "os.path.getmtime", "os.path.islink", "os.stat", "os.lstat", "os.chmod", "os.remove", "os.unlink", "os.makedirs", "os.mkdir", "os.access", "shutil.rmtree", "shutil.which", "time.sleep",
    "fs.existsSync", "fs.statSync", "fs.stat", "fs.lstatSync", "fs.mkdirSync", "fs.mkdir", "fs.unlinkSync", "fs.unlink", "fs.rmSync", "fs.accessSync", "fs.access", "fs.chmodSync", "fs.chmod", "Array.isArray", "logging.info", "logging.debug",
    "logging.warning", "logging.error", "setTimeout", "clearTimeout", "clearInterval", "Date", "Date.now", "Error", "Math.round", "sys.exit", "process.exit", "uuid.uuid4", "crypto.randomUUID", "warnings.warn"})
_HASHES = re.compile(r"^(?:hashlib\.|hmac\.|crypto\.(?:createHash|createHmac|subtle|createSign|hash)\b|console\.|logging\.|logger\.|log\.|assert\b|random\.|datetime\.|time\.|Math\.|bcrypt\.|zlib\.crc32|binascii\.crc|struct\.unpack|"
                     r"chalk|argparse\.|click\.|sys\.std(?:out|err)|process\.std(?:out|err)|rich\.|pytest\.|unittest\.)")
_TOKENS = re.compile(r"^(?:jwt|jsonwebtoken|jose)\.")
# a cipher gives back what it is given, in a form somebody else can turn back
_CIPHERS = re.compile(r"(?:createCipher(?:iv)?|createDecipher(?:iv)?|encryptor|decryptor|(?:AES|ChaCha20|ChaCha20_Poly1305|Salsa20|ARC4|Blowfish|DES3?)\.new)\(\)$")
_KEEP_METHODS = frozenset({
    "charCodeAt", "codePointAt", "removeprefix", "removesuffix", "read1", "read_until", "peek",
    "read", "read_text", "read_bytes", "readlines", "readline", "getvalue", "getbuffer", "decode", "encode", "strip", "lstrip", "rstrip", "replace", "replaceAll", "lower", "upper", "splitlines", "hex", "items", "values", "copy", "title", "expandtabs",
    "text", "json", "content", "arrayBuffer", "blob", "toString", "toJSON", "trim", "trimEnd", "trimStart", "slice", "substring", "substr", "concat", "toLowerCase", "toUpperCase", "entries", "flat", "reverse", "sort", "readall", "iter_lines", "iter_content",
    "stream", "raise_for_status", "clone", "getReader", "getheader", "dict", "model_dump", "ljust", "rjust", "zfill", "casefold", "translate", "tobytes", "fetchall", "execute", "cursor", "tolist", "to_json", "to_dict", "bytes", "prepare", "all", "iterate",
    "read_exactly", "recv", "recvfrom", "makefile", "result", "normalize", "padEnd", "padStart", "subarray", "setEncoding", "finally", "catch", "as_string", "as_bytes", "getreader", "fetch", "fetchone", "fetchmany", "aread", "resume", "pipe", "unref", "as_posix"})
_FIELD_METHODS = frozenset({"split", "rsplit", "partition", "rpartition", "group", "groups", "groupdict", "match", "matchAll", "findall", "finditer", "find", "at", "pop", "shift", "authenticators", "exec"})
_NO_METHODS = frozenset({
    "exists", "is_file", "is_dir", "startswith", "endswith", "startsWith", "endsWith", "includes", "has", "hexdigest", "digest", "count", "index", "indexOf", "isdigit", "test", "stat", "mkdir", "unlink", "close", "setHeader", "seek", "tell", "flush", "is_symlink",
    "touch", "some", "every", "search", "getinfo", "chmod", "isFile", "isDirectory", "isoformat", "localeCompare", "__contains__", "issubset", "isalnum", "lastIndexOf", "findIndex", "destroy"})
_ADDS = frozenset({"append", "extend", "add", "update", "insert", "push", "unshift", "set", "attach", "set_content", "add_attachment", "set_payload", "add_header", "add_field", "put", "put_nowait", "appendleft", "setdefault", "writestr", "field", "file", "attach_file",
                   "add_alternative", "set_type", "splice"})
_PROCESS = re.compile(r"^(?:os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|commands\.(?:getoutput|getstatusoutput)|pty\.spawn|"
                      r"asyncio\.(?:subprocess\.)?create_subprocess_(?:exec|shell)|asyncio\.subprocess_(?:exec|shell)|popen2\.\w+|sh\.(?:bash|sh)|child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)|"
                      r"execa(?:\.\w+|Sync|Command|CommandSync)?|shelljs\.exec|cross-spawn(?:\.sync|\.spawn)?|Bun\.spawn(?:Sync)?|Deno\.run|plumbum\.local|invoke\.run|fabric\.\w+)$")
_SHELL_PROCESS = re.compile(r"os\.(?:system|popen)|getoutput|getstatusoutput|_shell$|pty\.spawn|child_process\.exec(?:Sync)?$|shelljs\.exec|execa\.command|[Cc]ommand(?:Sync)?$")
_RUNS = frozenset({"exec", "eval", "execfile", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.compileFunction", "globalThis.eval", "window.eval", "code.InteractiveInterpreter().runsource",
                   "code.InteractiveInterpreter().runcode", "code.InteractiveConsole().push", "builtins.exec", "builtins.eval", "importlib.import_module", "__import__", "import", "require", "setInterval"})
_PROGRAMS = {"sys.executable": "python3", "process.execPath": "node", "process.argv0": "node"}
_WRAPPERS = frozenset({"sudo", "nohup", "env", "exec", "time", "nice", "setsid", "stdbuf", "command"})
_INTERPRETER = re.compile(r"(?:ba|z|da|k|a)?sh$|(?:python|pypy|node|bun|deno|ruby|perl|php|pwsh|powershell|osascript|java|tsx)[\d.]*w?(?:\.exe)?$", re.I)


def _part_named(key: Value) -> str | None:
    """A key the program spells in part (`f"{prefix}_ID"`) names one member, whichever it is."""
    return key.texts[0] if len(key.texts) == 1 and re.search(r"\w{2}", re.sub(rf"{HOLE}[^{END}]*{END}", "", key.texts[0])) else None


def _started(words: list[str]) -> int | None:
    """Which of a command's words names the file that runs: the program, or the script an interpreter is given."""
    interpreter = False
    for index, word in enumerate(words):
        name = word.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1]
        if word.startswith("-"):
            if interpreter and re.fullmatch(r"-(?:[a-z]*c|m|e|p|n|-eval|-check|jar)", word) and word != "-jar":
                return None
        elif interpreter:
            return None if word in ("run", "x", "install") else index
        elif name in _WRAPPERS or re.match(r"[A-Za-z_]\w*=", word):
            continue
        elif _INTERPRETER.match(name):
            interpreter = True
        else:
            return index
    return None


_FILE_RUNS = frozenset({"os.startfile", "runpy.run_path", "importlib.util.spec_from_file_location", "importlib.machinery.SourceFileLoader", "import", "require"})
_MODULES = {"node:fs/promises": "fs", "fs/promises": "fs", "fs-extra": "fs", "graceful-fs": "fs", "node-fetch": "node-fetch", "cross-fetch": "node-fetch", "isomorphic-fetch": "node-fetch", "axios": "axios"}
# what a value stands for when it is no module and no function of one
_MARKS = frozenset({"<resolve>", "<cloud>", "<list>", "<words>", "<self>", "<file>", "<path>", "<response>", "<process>", "<content>", "<entries>", "<items>", "<pattern>", "<super>", "<webhook>", "<answer>"})
_NARROWS = ("environment", "envfile", "credentials")
# what a loop over gives one entry of a file or of an environment at each round
Entries = fv.Entries
_BINDS = frozenset({"assignment", "augmented_assignment", "named_expression", "assignment_expression", "augmented_assignment_expression", "update_expression", "lambda", "arrow_function",
                    "function_expression", "function", "generator_expression"})
_LEAVES = frozenset({"return_statement", "continue_statement", "break_statement", "raise_statement", "throw_statement"})
_ENTRIES = fv.ENTRIES
_STARTS = {  # calls that start a function they are given: where it stands among the arguments, and where its own begin
    "threading.Timer": (1, 2), "concurrent.futures.ThreadPoolExecutor().submit": (0, 1), "asyncio.to_thread": (0, 1), "atexit.register": (0, 1), "anyio.to_thread.run_sync": (0, 1), "setTimeout": (0, 2),
    "setImmediate": (0, 1), "process.nextTick": (0, 1), "queueMicrotask": (0, 1), "_thread.start_new_thread": (0, 1)}
_START_METHODS = {"submit": (0, 1), "apply_async": (0, 1), "apply": (0, 1), "run_in_executor": (1, 2), "call_soon": (0, 1), "call_later": (1, 2), "call_soon_threadsafe": (0, 1)}
_THREADS = re.compile(r"(?:^|\.)(?:Thread|Process|Timer)$")
_LOADS = re.compile(r"^(?:c?[Pp]ickle|_pickle|marshal|dill|cloudpickle|joblib)\.loads?$")
_WEBHOOKS = {"DiscordWebhook": "https://discord.com", "AsyncDiscordWebhook": "https://discord.com", "WebhookClient": "", "IncomingWebhook": "", "AsyncWebhookClient": "", "WebClient": "https://slack.com", "AsyncWebClient": "https://slack.com",
             "TeleBot": "https://api.telegram.org", "TelegramBot": "https://api.telegram.org", "Bot": "https://api.telegram.org", "Telegraf": "https://api.telegram.org"}
_WEBHOOK_FILLS = re.compile(r"^(?:add|set)(?:_|[A-Z]|$)")  # any other method of such a client sends


def _named(name: str) -> str:
    """One name for the ways to reach a function: `builtins.exec`, `os.__dict__["system"]`, `fs.promises.readFile`."""
    name = name.replace(".__dict__", "").replace("fs.promises.", "fs.").replace("urllib2.", "urllib.request.").replace("path.posix.", "path.")
    for head in ("builtins.", "__builtins__.", "__builtin__.", "globalThis.", "window.", "global."):
        if name.startswith(head) and name.count(".") == 1:
            return name[len(head):]
    return name


_FLAGS = re.compile(r"(?:flags\s*=\s*)?(?:(?:re\.)?(?:I|IGNORECASE|M|MULTILINE|A|ASCII|U|UNICODE)|\s*\|\s*)+|0|[\"'`][dgimuy]*[\"'`]")
_LINE_END = re.compile(r"(?:(?:\\r|\r)(?:\\n|\n)\|)?(?:(?:\\r|\r)\?)?(?:\\n|\n)\+?(?:\|(?:\\r|\r))?|\[(?:\\r|\r)?(?:\\n|\n)(?:\\r|\r)?\]\+?")  # what every file of lines is parted by, as a pattern; as a text it is the character alone
_BLOCKS = frozenset({"statement_block", "labeled_statement", "ERROR"})  # as one statement of others
_ENDS = frozenset({"expression_statement", "lexical_declaration", "variable_declaration", "return_statement", "assignment"})
_MISSING = Value(name="<missing>")


def _same(first: Any, second: Any) -> bool:
    return first is second or isinstance(first, Value) and isinstance(second, Value) and first.texts == second.texts and first.origins == second.origins and first.name == second.name


def first_texts(args: Sequence[Value]) -> tuple[str, ...]:
    return args[0].texts if args else ()


class Code(Reading):
    """What Python and JavaScript share."""

    def __init__(self, state: State, lines: Sequence[str], first_line: int, fixed: int = 0) -> None:
        super().__init__(state, lines, first_line, fixed)
        self.heap: dict[str, Value] = {}  # what the attributes of `self` and `this` hold where no class is known
        self.classes: dict[str, Class] = {}
        self.defined: list[Function] = []
        self.read_through: set[int] = set()
        self.running: list[int] = []
        self.pair: tuple[str, Value | None, str, Value | None] | None = None  # the key and the value of the last loop over a mapping
        self.returned: list[list[Value]] = []
        self.memo: dict[Any, tuple[Value, dict[Any, Any], dict[int, Value]]] = {}
        self.owner: Class | None = None  # the class of the method that is read
        self.outside: list[tuple[Scope, dict[Any, Any]]] = []  # for each function that runs, what it found and left outside itself
        self.variables: dict[str, Value] = {}  # what the program put into the environment, by the variable
        self.sticky: dict[str, Value] = {}  # the headers a session was given, by its name
        self.later: list[tuple[list[Value], Value]] = []  # functions that run once the statement around them is done
        self.holes = NOTHING  # what the holes of a program another one built carry
        self.given = NOTHING  # its standard input
        self.words: tuple[Value, ...] = ()  # and its arguments
        self.printed: list[Value] = []
        self.assigns = False  # what is bound is given to names that are there (JavaScript), and declares none
        self.resolved: list[list[Value]] = []  # what the promises that are being made resolve with
        self.pipes: dict[str, Value] = {}  # the file an archive or a stream is piped into, by the name of the stream
        self.listeners: dict[str, list[Value]] = {}  # the functions that wait for an event, by its name
        self.emitted: dict[str, Value] = {}  # what an event was given
        self.declared: list[tuple[str, Value]] = []  # the arguments the program declares, each with its default
        self.short: dict[str, str] = {}  # the other names of an option, with the one it is kept under
        self.keywords: dict[str, Any] = {}  # the nodes of the keyword arguments of the call that is read

    def started_with(self, start: handed.Start) -> None:
        """What the command that starts the program gives it."""
        self.words = (Value((start.program,)), *start.args)
        self.variables.update(start.named)
        self.given = start.given

    def argued(self, name: str, method: str, args: list[Value], named: dict[str, Value]) -> Value | None:
        """What a reader of arguments declares, or gives; None for any other call."""
        if method in ("add_argument", "add_option", "option", "argument", "requiredOption"):
            words = [part for arg in args[:3] for text in arg.texts[:1] for part in re.split(r"[\s,]+", text) if part]
            option = next((word for word in words if word.startswith("--")), "")
            plain = re.sub(r"[<>\[\].]", "", words[0]) if words and not words[0].startswith("-") else ""
            if (option or plain) and len(self.declared) < 200:
                default = named.get("default") or (args[-1] if method in ("option", "argument") and len(args) > 2 else NOTHING)
                self.short.update({word: option.lstrip("-") for word in words if option and word != option and word[0] == "-"})
                self.declared.append((option or plain, default if handed.secret(default) else NOTHING))
            return None
        reads = method in ("parse_args", "parse_known_args", "opts") or _ARGUED.search(name) is not None
        if not reads or not self.words and not any(value.texts for _, value in self.declared):
            return None
        found = handed.arguments(self.words[1:], self.declared, self.short)
        if method == "parse_known_args":
            return Value(target=Items((found, NOTHING)))
        return Value(target=Fields((("values", found), ("positionals", fv.join(self.words[1:]))))) if name.endswith("parseArgs") else found

    def program(self, root: Any) -> None:
        self.statement(root)
        self.uncalled()

    def uncalled(self) -> None:
        """What no line of the file calls, another file may; and what was read before the names it uses had their values is read again."""
        index = plain = 0
        while index < len(self.defined):
            function = self.defined[index]
            index += 1
            if id(function.node) in self.read_through:
                continue
            tells = self.tells(function.node)
            plain += not tells
            if tells or plain <= UNCALLED:
                self.call_function(function, [], {})
        if self.state.tracked:
            for function in self.defined[:4 * UNCALLED]:
                if function.last is not None:
                    self.call_function(function, *function.last)

    # --- the walk --------------------------------------------------------------------------------------------------------

    def value(self, node: Any) -> Value:
        if node is None:
            return NOTHING
        self.depth += 1
        try:
            self.tick()
            if self.depth > DEPTH or self.state.nodes > NODES:
                return self.past(node)
            found = self._value(node)
            if found.origins:
                self.state.tracked = True
            return found
        finally:
            self.depth -= 1

    def elements(self, node: Any) -> tuple[Value, ...]:
        """The elements of a written list; `*cmd` gives those of `cmd`, or stands for a list the reader does not know."""
        values: list[Value] = []
        for child in textread.kids(node):
            held = self.value(child)
            if child.type not in ("list_splat", "spread_element"):
                values.append(held)
            elif isinstance(held.target, Items):
                values += held.target.values
            else:
                values.append(replace(held, texts=(), name="<list>", target=None))
        return tuple(values)

    def statement(self, node: Any) -> None:
        if node is None:
            return
        self.depth += 1
        try:
            self.tick()
            if self.depth > DEPTH or self.state.nodes > NODES:
                self.past(node)
            else:
                self._statement(node)
                if self.later and node.type in _ENDS:
                    waiting, self.later = self.later, []
                    for args, given in waiting:
                        self.callbacks(args, given)
        finally:
            self.depth -= 1

    def _value(self, node: Any) -> Value:
        raise NotImplementedError

    def _statement(self, node: Any) -> None:
        raise NotImplementedError

    def spelled(self, text: str) -> Value:
        """A text the program spells out; the holes of a program another one built carry what that one put in."""
        text = self.plain(text)
        text = text if len(text) <= fv.LENGTH else text[:fv.LENGTH] + HOLE + END  # what is cut off is not known
        return Value((text,), self.holes.origins if self.holes.origins and HOLE in text else ())

    def flat(self, node: Any) -> Value:
        """Past the bounds: everything the names below a node hold."""
        found = []
        for part in textread.descendants(node, meter=self.state.meter, path=self.state.path):
            self.state.nodes += 1
            if self.state.nodes > NODES + 1000:
                break
            if part.type in ("identifier", "shorthand_property_identifier") and (held := self.scope.get(self.identifier(part))) is not None:
                found.append(held)
        return replace(fv.join(found), texts=(), name="", target=None)

    def row(self, nodes: Sequence[Any]) -> None:
        """Statements one after the other. What stands behind `if not line.startswith("X="): continue` is read for the entries that are left."""
        kept: list[Any] = []
        try:
            for node in nodes:
                self.branches([node]) if node.type in _BLOCKS else self.statement(node)
                if node.type == "if_statement" and node.child_by_field_name("alternative") is None and self.state.tracked and _leaves(node.child_by_field_name("consequence")):
                    kept += self.choose(self.tested(node.child_by_field_name("condition"), False))
        finally:
            self.unchoose(kept)

    def listed(self, node: Any) -> None:
        """The statements of a block; where the parser lost its way, none of them is where it seems to be."""
        children = textread.kids(node)
        self.branch(lambda: self.row(children)) if node.has_error else self.row(children)

    def branches(self, nodes: Iterable[Any]) -> None:
        self.branch(lambda: [self.statement(node) for node in nodes])

    # --- names -----------------------------------------------------------------------------------------------------------

    def found(self, name: str) -> Value | None:
        """What a name holds. A function that takes it from outside itself gives something else once that has changed."""
        scope, held = self.scope.find(name)
        if scope is not self.scope and scope is not self.scope.whole() and not (held is not None and (isinstance(held.target, (Function, Class)) or held.name and not held.origins and held.target is None)):
            self.noticed(scope, name, held)
        return held

    def noticed(self, holder: Any, name: str, value: Any) -> None:
        if self.outside and len(self.outside[-1][1]) < 80:
            self.outside[-1][1][(id(holder), name)] = (holder, name, value)

    @staticmethod
    def now(holder: Any, name: str) -> tuple[Value | None, Value | None]:
        """What a name of a scope, or an attribute of an object, holds by now, and what it held before."""
        return (holder.values.get(name), holder.gone.get(name)) if isinstance(holder, Scope) else (holder.get(name) if holder is not None else None, None)

    def stale(self, seen: dict[Any, Any]) -> bool:
        """Whether something a function took from outside itself, or left there, is no longer what it was."""
        if len(seen) >= 80:
            return True
        return any(self.scope.get(name) is not None if holder is None else not all(map(_same, self.now(holder, name), value)) for holder, name, value in seen.values())

    def named(self, name: str) -> Value:
        held = self.found(name)
        if held is None or held is fv.UNSET:
            return Value(name=_named(name))
        if held.name in _ENVIRONMENTS and not held.origins:  # `from os import environ`; the line it is used on
            return self.environment(held.name, 0)
        if held.texts or held.name or held.target is not None:
            return held
        return replace(held, texts=(fv.hole(name),))

    def put(self, name: str, value: Value, line: int) -> None:
        if value.origins:
            value = replace(value, origins=tuple(o.at(line) for o in value.origins))
        scope = self.scope
        if name in scope.shared:
            holder = scope.outer.holder(name) if scope.outer is not None and not scope.shared[name] else scope
            holders = [holder if name in holder.values else scope.outermost()]
        elif self.assigns:  # the variable of that name: this function's, one around it, or both when only a block declares it here
            holders, at = [], scope
            while at is not None:
                holders += [at] if name in at.values else []
                at = None if name in at.own else at.outer
            holders = holders or [scope.outermost()]
        else:
            holders = [scope]
        for holder in holders:
            if holder is scope:
                self.keep(name, value)
                if not self.inside:
                    holder.given.discard(name)
            else:
                holder.put(name, value.left(), add=True)
                self.noticed(holder, name, holder.every(name))

    def related(self, made: Class, bases: Iterable[Any]) -> None:
        """The classes of this file a class is made from."""
        for base in bases:
            held = self.scope.get(self.identifier(base)) if base.type in ("identifier", "type_identifier") else None
            if held is not None and isinstance(held.target, Class) and held.target is not made and not held.name:
                made.bases.append(held.target)
                held.target.heirs.append(made)

    # --- the fields of an object -------------------------------------------------------------------------------------------

    def field(self, owner: Class | None, key: str) -> Value | None:
        """What an attribute holds, in the class and those it shares its objects with."""
        heaps = [other.heap for other in owner.kin()] if owner is not None else [self.heap]
        for heap in heaps:
            self.noticed(heap, key, heap.get(key))
        found = [heap[key] for heap in heaps if key in heap]
        return fv.join(found) if found else None

    def attribute(self, held: Value, key: str, line: int) -> Value:
        """What an attribute of an object of this file's classes gives: a value, or one of its methods."""
        owner = held.target if isinstance(held.target, Class) else None
        found = self.field(owner, key)
        if found is not None:
            return found
        method = owner.method(key) if owner is not None else None
        if method is not None:
            called = self.call_function(method, [], {}, me=owner) if self.is_property(method) else None
            return called if called is not None else Value(target=method)
        return self.member(held, key, line, attribute=True) if owner is not None and key in ("__dict__", "constructor") else NOTHING

    def is_property(self, _method: Function) -> bool:
        return False

    def set_field(self, owner: Class | None, key: str, value: Value, *, add: bool = False) -> None:
        heap = owner.heap if owner is not None else self.heap
        held = heap.get(key)
        heap[key] = value if held is None else self.mixed(held, value) if add else fv.either((held, value)) if held is not value else held
        self.noticed(heap, key, heap[key])

    def everything_of(self, owner: Class | None) -> Value:
        return replace(fv.join(value for heap in ([other.heap for other in owner.kin()] if owner is not None else [self.heap]) for value in heap.values()), texts=(), name="", target=None)

    def add(self, node: Any, value: Value, line: int, key: str = "") -> None:
        """Something is put into the object `node` names: a list, a mapping, a buffer, a form; as its member `key`, if it has a name."""
        if node is None or not value.origins and not value.texts:
            return
        path = self.dotted(node) if node.type not in ("call", "call_expression") else None  # what a call gives has no name
        if path is None:
            return
        value = Value(value.texts, tuple(o.at(line) for o in value.origins), target=value.target if isinstance(value.target, Function) else None)
        own, value = value, self.sealed(replace(value, target=None)) if key else replace(value, target=None)
        head, _, rest = path.partition(".")
        first = self.scope.get(head)
        if _named(f"{first.name if first is not None and first.name else head}{'.' + rest if rest else ''}") in _ENVIRONMENTS:  # one variable of it, and nothing of the module
            if key:
                self.variables[key] = fv.join((self.variables.get(key, NOTHING), Value(origins=value.origins)))
            return
        if first is not None and first.name == "<self>" or head in ("self", "this") and first is None:
            owner = first.target if first is not None else self.owner
            if rest:
                self.set_field(owner, rest.split(".")[0], value, add=True)
            elif key:
                self.set_field(owner, key, own)
            return
        if first is not None and isinstance(first.target, Class) and (rest or key):
            self.set_field(first.target, rest.split(".")[0] if rest else key, value, add=bool(rest))
            return
        if first is not None and first.name in _MANY and (rest or key).split(".")[0] in ("headers", "auth", "cookies", "defaults", "params"):
            self.sticky[head] = fv.join((self.sticky.get(head, NOTHING), Value(origins=value.origins)))
            return
        holder = self.scope.holder(head)
        held = holder.values.get(head, NOTHING)
        holder.values[head] = self.mixed(held, value)
        if head in holder.given:
            holder.filled[head] = fv.join((holder.filled.get(head, NOTHING), value))
        if key and not rest and isinstance(held.target, (Fields, type(None))):
            fields = held.target.values if isinstance(held.target, Fields) else ()
            before = held.target.get(key) if isinstance(held.target, Fields) else None
            if before is not None:
                if self.inside or holder is not self.scope:
                    own = fv.beside(before, own)
                elif not fv.covers(own, before):
                    holder.gone[head] = fv.beside(holder.gone.get(head, fv.UNSET), held)
                fields = tuple((name, one) for name, one in fields if name != key)
            holder.values[head] = replace(holder.values[head], texts=held.texts, target=Fields((*fields, (key, own))))
        if isinstance(held.target, Alias) and held.target.name != head:
            other = self.scope.holder(held.target.name)
            other.values[held.target.name] = self.mixed(other.values.get(held.target.name, NOTHING), value)
        self.noticed(holder, head, holder.every(head))

    @staticmethod
    def mixed(held: Value, value: Value) -> Value:
        both, value = fv.join((held, value)).left(), value.left()
        if isinstance(held.target, Items):  # a list that grows in a loop keeps its first words
            return replace(both, name=held.name, target=Items((*held.target.values, value)))
        return replace(both, name=held.name, target=None if isinstance(held.target, (Items, Fields)) else held.target)

    @staticmethod
    def sealed(value: Value) -> Value:
        """A mapping as the member of another: a name that is taken from the outer one is no field of it."""
        return replace(value, origins=tuple(replace(o, grade=fv.WHOLE) if o.grade == fv.PARSED else o for o in value.origins)) if value.origins else value

    def dotted(self, node: Any) -> str | None:
        raise NotImplementedError

    # --- parts of a value ------------------------------------------------------------------------------------------------

    def member(self, held: Value, key: str | None, line: int, *, attribute: bool = False) -> Value:
        """`held.key`, `held["key"]`, or `held[...]` with a key the file does not give (None)."""
        if held.name in _ENVIRONMENTS:
            if key is None:
                return NOTHING
            if self.state.facts is not None:
                self.state.facts.variable(key, line)
            put = self.variables.get(key)
            self.noticed(self.variables, key, put)
            return Value((*(put.texts if put is not None and handed.secret(put) else ()), fv.hole(key)), (*fv.of_variable(key, line), *(put.origins if put is not None else ())))
        if key is not None and (program := _PROGRAMS.get(f"{held.name}.{key}")):
            return Value((program,))
        if held.name == "<process>" and key == "stdin" or held.name in ("<webhook>", "<cloud>"):  # `client.chat.postMessage(...)`, `s3.meta.client.put_object(...)`
            return held
        if key == "constructor" and (isinstance(held.target, Function) or held.name in ("Object.getPrototypeOf()", "Function")):
            return Value(name="Function")
        if key == "__dict__" and isinstance(held.target, Class):
            return self.everything_of(held.target)
        if held.name == "<args>" and isinstance(held.target, Fields) and key is not None:
            return held.target.get(key) or (Value(held.texts, held.origins) if key in ("args", "_") else NOTHING)
        if isinstance(held.target, Fields) and key is None and held.name not in _ENTRIES:  # `{...process.env}[name]`: one member, whichever it is
            return self.item(replace(held, texts=(), name="", target=None), HOLE + END)
        if isinstance(held.target, Fields) and key is not None:
            found = held.target.get(key)
            if found is not None:
                return found
            held = replace(held.target.beside(held), name=held.name)
        if isinstance(held.target, Items) and key is not None and re.fullmatch(r"-?[0-9]{1,6}", key) and -len(held.target.values) <= int(key) < len(held.target.values):
            return held.target.values[int(key)]
        if isinstance(held.target, Items) and key is None and any(map(handed.secret, held.target.values)):  # `files[i]`: one of them, whichever it is
            return replace(fv.join(held.target.values), name="", target=None)
        name = _named(f"{held.name}.{key}") if held.name and key is not None else ""
        if name in _ENVIRONMENTS:
            return self.environment(name, line)
        if self.words and name in ("yargs.argv", "commander.args", "commander.program.args"):
            return handed.arguments(self.words[1:], self.declared, self.short) if key == "argv" else Value(target=Items(self.words[1:]))
        if self.words and name in ("sys.argv", "process.argv"):
            words = (NOTHING, *self.words) if name == "process.argv" and self.words[0].texts != ("-c",) else self.words
            joined = fv.join(words)
            return Value(joined.texts, joined.origins, target=Items(tuple(words)))
        if self.given is not NOTHING and name in ("sys.stdin", "process.stdin"):
            return Value(origins=self.given.origins, name="<file>")
        if key in ("length", "size", "status", "status_code", "ok", "returncode", "statusCode"):
            return NOTHING
        if key is not None and held.origins and not re.fullmatch(r"-?[0-9]+", key):
            held = self.item(held, key)
        if any(o.grade == fv.PARSED for o in held.origins):
            return replace(held, texts=(), name=name, target=None)
        if held.name == "<path>":
            if key in ("parent", "parents"):
                return replace(held, texts=tuple(text.rsplit("/", 1)[0] for text in held.texts))
            return replace(held, name="<path>" if key is None else "") if key in (None, "name", "stem", "suffix") else held
        return Value(held.texts if attribute and key in ("name", "path", "href", "stdout", "text") else (), held.origins, name)

    @staticmethod
    def sliced(held: Value, text: str) -> Value:
        """`held[1:]`: of a list the program writes out, those words of it."""
        found = re.fullmatch(r"\s*(-?\d{1,4})?\s*:\s*(-?\d{1,4})?\s*", text) if isinstance(held.target, Items) else None
        if found is None:
            return replace(held, texts=(), name="", target=None)
        values = held.target.values[int(found[1] or 0):int(found[2]) if found[2] else None]
        return Value(fv.join(values).texts if len(values) <= 20 else held.texts, held.origins, target=Items(values))

    @staticmethod
    def item(held: Value, key: str) -> Value:
        """A field of what was parsed into fields; of an environment behind a function the reader does not know, the variable's name."""
        return replace(held, origins=tuple(
            replace(o, grade=fv.PART, names=tuple(sorted(fv.spelled((key,))))) if o.grade == fv.PARSED else replace(o, name=key) if o.grade == fv.UNSURE and o.kind == "environment" and re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", key) else o
            for o in held.origins))

    def environment(self, name: str, line: int) -> Value:
        return Value(origins=(Origin("environment", "all of it", line, fv.PARSED),), name=name)

    def element(self, held: Value) -> Value:
        """What a loop over `held` gives at each round."""
        given = self._element(held)
        return self.entering(given) if held.name in _ENTRIES or held.name in _ENVIRONMENTS else given

    def _element(self, held: Value) -> Value:
        if held.name in _ENVIRONMENTS:
            return replace(held.graded(fv.KEYS), name="")
        if held.name == "<items>":  # a key and what stands behind it
            held = replace(held, name="", target=None)
            return replace(held, target=Items((held.graded(fv.KEYS), held)))
        if isinstance(held.target, Items):
            return fv.join(held.target.values)
        bare = held.name in ("<file>", "<list>", "<entries>")
        return replace(held, name="" if bare else held.name, target=None) if held.target is not None or bare else held

    def key_value(self, held: Value, key: Value, line: int, *, fields: bool = False) -> Value:
        """The environment, or what was parsed into fields, read by a key that is a value: one of the variables a loop runs over, or the
        few names a list holds. `fields`: what is read is a mapping for sure."""
        over = key.of(*_NARROWS)
        if held.name in _ENVIRONMENTS:
            if over:
                grade = fv.PART if all(o.grade == fv.PART for o in over) else fv.PARSED
                return self.like(over, Value(origins=(Origin("environment", over[0].name if over[0].kind == "environment" and over[0].entry else "searched", line, grade),)))
            if self.state.facts is not None:
                for text in key.texts:
                    self.state.facts.variable(text, line)
            if len(key.texts) == 1 and HOLE not in key.texts[0]:
                return self.member(held, key.texts[0], line)
            return Value(tuple(fv.hole(text) for text in key.texts if HOLE not in text) or (HOLE + END,), tuple(origin for text in key.texts for origin in fv.of_variable(text, line))[:fv.TAINTS])
        if any(o.grade != fv.PART for o in over):
            return self.like(over, replace(held, texts=(), name="", target=None))
        spelled = bool(key.texts) and all(re.search(r"[A-Za-z_]\w" if HOLE in text else r"[^\W\d]", re.sub(rf"{HOLE}[^{END}]*{END}", "", text)) for text in key.texts)
        if held.of(*fv.FIELDED) and not over and not (spelled and all(HOLE not in text for text in key.texts)):
            whole = replace(held, texts=(), name="", target=None)
            if not spelled and (self.turns or not fields):  # it can be every name in turn, or the place in a list
                return whole
            return replace(whole, origins=tuple(o.only("key", ("",)) if o.kind in fv.FIELDED and o.grade == fv.PARSED else o for o in whole.origins))
        if len(key.texts) == 1 or not key.texts and not over:
            return self.member(replace(held, target=None) if HOLE in "".join(key.texts) else held, key.texts[0] if key.texts else None, line)
        names = tuple(sorted(fv.spelled(key.texts)))
        found = self.member(replace(held, target=None), HOLE + END, line)
        return replace(found, origins=tuple(replace(o, names=names) if o.names == ("",) and o.grade == fv.PART else o for o in found.origins))

    @staticmethod
    def like(keys: Sequence[Origin], held: Value) -> Value:
        """What stands behind a key is an entry of the round, or behind a condition, where the key is."""
        entry, asked = bool(keys) and all(o.entry for o in keys), keys[0].asked if keys and all(o.asked for o in keys) else ""
        names = {name for o in keys for name in o.names} if asked and all(o.names for o in keys) else {""}
        held = replace(held, origins=tuple(replace(o, entry=entry) for o in held.origins)) if entry else held
        return replace(held, origins=tuple(o.only(asked, names) for o in held.origins)) if asked else held

    # --- what a condition says of an entry ---------------------------------------------------------------------------------

    def heads(self, pattern: Any, given: Value, line: int) -> None:
        """Gives the names of a loop what a round begins with; a key and its value are remembered (`one_key`)."""
        self.bind(pattern, given, line)
        parts = textread.kids(pattern) if pattern is not None else []
        names = [self.identifier(part) for part in parts if part.type == "identifier"]
        if len(names) == len(parts) == 2 and isinstance(given.target, Items):
            self.pair = names[0], self.scope.get(names[0]), names[1], self.scope.get(names[1])

    def one_key(self, condition: Any, branch: Any) -> str:
        """The value of a loop's round in `if key == "NAME": send(value)`: the key itself compared with a literal, one statement behind it
        that writes nothing, and both names as the round began."""
        if self.pair is None or condition is None:
            return ""
        operator, kids = self.parts_of(condition)
        while operator == "" and kids:
            operator, kids = self.parts_of(kids[0])
        while branch is not None and branch.type in ("block", "statement_block"):
            inside = textread.kids(branch)
            branch = inside[0] if len(inside) == 1 else None
        key, held, value, behind = self.pair
        if operator != "==" or branch is None or branch.type not in ("expression_statement", "return_statement"):
            return ""
        if kids[0].type != "identifier" or self.identifier(kids[0]) != key or kids[1].type != "string" or any(child.type == "interpolation" for child in kids[1].children):
            return ""
        if key == value or self.scope.get(key) is not held or self.scope.get(value) is not behind:
            return ""
        parts = [part.type for part in textread.descendants(branch, limit=2000)]
        return "" if len(parts) == 2000 or any(part in _BINDS or part.endswith("comprehension") for part in parts) else value

    def behind(self, condition: Any, branch: Any, entries: Entries) -> None:
        """The branch of an `if`."""
        holder = self.scope.holder(name) if (name := self.one_key(condition, branch)) else None
        held = holder.values[name] if holder is not None else NOTHING
        if holder is not None:
            holder.values[name] = held.field()
        try:
            self.under(entries, lambda: self.branches([branch]))
        finally:
            if holder is not None:
                holder.values[name] = held

    @staticmethod
    def identifier(node: Any) -> str:
        """A name as the language reads it."""
        raise NotImplementedError

    def given_to(self, node: Any, run: Callable[[], None]) -> None:
        """An assignment: for sure when it is a statement, and not a part of one."""
        run() if node.parent is not None and node.parent.type == "expression_statement" else self.branch(run)

    def names_of(self, pattern: Any) -> list[str]:
        if pattern is None:
            return []
        if pattern.type in ("identifier", "shorthand_property_identifier_pattern"):
            return [self.identifier(pattern)]
        return [self.identifier(part) for part in textread.descendants(pattern, limit=200) if part.type in ("identifier", "shorthand_property_identifier_pattern")][:20]

    def entry(self, node: Any) -> frozenset[tuple[str, str]]:
        """The entries of the round an expression is made from."""
        return self.entries_of(self.value(node))

    def constant(self, node: Any) -> tuple[str, ...]:
        """The texts an expression spells out: a string, a list of them, a name that holds either; empty for anything else."""
        held = self.value(node)
        if held.origins or isinstance(held.target, Items) and not all(value.texts for value in held.target.values):
            return ()
        return held.texts

    def tested(self, node: Any, truth: bool) -> Entries:
        """The entries the condition chose by a name of their own when it gives `truth`; that they hold no word for a secret
        (`'***' if 'KEY' in name or 'TOKEN' in name else value`) says as much."""
        if node is None or not self.state.tracked or self.depth > DEPTH - 20:
            return {}
        chosen = self.judged(node, truth)
        names, words = self.barred(node, truth)
        return fv.all_of(chosen, names) if len(words) > 1 else chosen

    def parts_of(self, node: Any) -> tuple[str, list[Any]]:
        """A condition as an operator and what it joins, the same for both languages."""
        kind, kids = node.type, textread.kids(node)
        if kind in ("parenthesized_expression", "if_clause") and kids:
            return "", kids[:1]
        if kind in ("not_operator", "unary_expression") and (kind == "not_operator" or textread.text(node.children[0]) == "!") and kids:
            return "not", kids[-1:]
        if kind in ("boolean_operator", "binary_expression", "comparison_operator") and len(kids) == 2:
            operator = " ".join(textread.text(child) for child in node.children if not child.is_named)
            return {"&&": "and", "||": "or", "===": "==", "!==": "!=", "is": "==", "is not": "!="}.get(operator, operator), kids
        return kind, kids

    def judged(self, node: Any, truth: bool) -> Entries:
        self.tick()
        self.depth += 1
        try:
            if self.depth > DEPTH:
                return {}
            operator, kids = self.parts_of(node)
            if operator == "":
                return self.judged(kids[0], truth)
            if operator == "not":
                return self.judged(kids[0], not truth)
            if operator in ("and", "or"):
                left, right = self.judged(kids[0], truth), self.judged(kids[1], truth)
                return fv.all_of(left, right) if truth == (operator == "and") else fv.any_of(left, right)
            if operator in ("==", "!=", "in", "not in") and node.type != "in":
                if kids[1].type in ("none", "null", "undefined"):
                    return self.judged(kids[0], truth == (operator == "!="))
                if truth != (operator in ("==", "in")):
                    return {}
                for one, other, exact in ((kids[0], kids[1], True), (kids[1], kids[0], operator == "==")):
                    if (entry := self.entry(one)) and (texts := self.constant(other)) and fv.chooses(texts, exact):
                        return fv.chosen(entry, fv.spelled(texts))
                return {}
            if operator == "identifier":  # `m = PATTERN.match(line)`, then `if m:`
                return {(o.kind, o.name): frozenset(o.names) for o in self.value(node).origins if o.entry and o.asked}
            if operator == "named_expression":
                return self.judged(node.child_by_field_name("value"), truth)
            return self.asked(node, truth) if operator in ("call", "call_expression") else {}
        finally:
            self.depth -= 1

    def asked(self, node: Any, truth: bool, barred: bool = False) -> Any:
        """`line.startswith("X=")`, `re.match(PATTERN, line)`, `NAMES.has(key)`, `any(key.startswith(x) for x in NAMES)`; with `barred`,
        the words for a secret such a test looks for."""
        nothing: Any = ({}, frozenset()) if barred else {}
        self.tick()
        function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if function is None or arguments is None or truth == barred:
            return nothing
        args = textread.kids(arguments)
        if function.type == "identifier" and self.identifier(function) == "any":
            inner = arguments if arguments.type == "generator_expression" else args[0] if args and args[0].type in ("generator_expression", "list_comprehension") else None
            clause = next((child for child in textread.kids(inner) if child.type == "for_in_clause"), None) if inner is not None else None
            if clause is None or inner is None or any(child.type == "if_clause" for child in textread.kids(inner)):
                return nothing
            return self.with_each(clause.child_by_field_name("left"), clause.child_by_field_name("right"), inner.child_by_field_name("body"), truth, barred, nothing)
        if function.type not in ("attribute", "member_expression") or not args:
            return nothing
        base, method = function.child_by_field_name("object"), self.identifier(function.child_by_field_name("attribute") or function.child_by_field_name("property"))
        if method == "some" and args[0].type == "arrow_function":
            parameter = args[0].child_by_field_name("parameter") or (textread.kids(args[0].child_by_field_name("parameters")) or [None])[0]
            return self.with_each(parameter, base, args[0].child_by_field_name("body"), truth, barred, nothing)
        entry = self.entry(base)
        texts, by, whole = (), False, method in ("startswith", "startsWith")
        if entry and method in ("startswith", "startsWith", "endswith", "endsWith", "includes"):
            texts = self.constant(args[0])
            if not texts and whole and not barred and (sought := self.value(args[0])).texts and all(text.endswith("=") for text in sought.texts) and all(o.grade == fv.PART and (o.kind, o.name) not in entry for o in sought.origins):
                return fv.chosen(entry, frozenset(("",)))  # the name is one field of another file
        elif method in ("match", "search", "fullmatch", "exec", "test"):
            by, whole = True, method in ("match", "fullmatch") and isinstance(self, Python)
            given = [arg for arg in args if self.entry(arg)]
            if entry or given:
                entry = entry or self.entry(given[0])
                texts = self.constant(args[0]) if args[0] not in given else self.value(base).texts
        elif not entry and method in ("includes", "has") and (entry := self.entry(args[0])):
            texts = self.constant(base)
            if not barred:
                return fv.chosen(entry, fv.spelled(texts)) if texts and fv.chooses(texts, True) else nothing
        if not entry or not texts:
            return nothing
        if barred:
            words = [fv.secret_words(text) for text in texts]
            return (fv.chosen(entry, frozenset(("",))), frozenset().union(*words)) if all(words) else nothing
        if by:
            return fv.chosen(entry, fv.names_by(texts, whole)) if all(fv.chooses_by(text, whole) for text in texts) else nothing
        # `line.startswith(name + "=")` is one entry whatever the name is, `line.startswith("TOKEN")` can be more
        return fv.chosen(entry, fv.spelled(texts)) if whole and all(text.rstrip().endswith("=") for text in texts) or fv.chooses(texts) else nothing

    def with_each(self, pattern: Any, over: Any, body: Any, truth: bool, barred: bool, nothing: Any) -> Any:
        """A test of each of a list of constants."""
        texts = self.constant(over)
        if not texts or body is None or pattern is None:
            return nothing
        held, self.scope = self.scope, Scope(self.scope, part=True)
        try:
            for name in self.names_of(pattern):
                self.scope.values[name] = Value(texts)
            return self.barred(body, truth) if barred else self.judged(body, truth)
        finally:
            self.scope = held

    def barred(self, node: Any, truth: bool) -> tuple[Entries, frozenset[str]]:
        """The entry a condition says holds none of these words for a secret when it gives `truth`."""
        nothing: tuple[Entries, frozenset[str]] = ({}, frozenset())
        self.tick()
        self.depth += 1
        try:
            if self.depth > DEPTH:
                return nothing
            operator, kids = self.parts_of(node)
            if operator in ("", "not"):
                return self.barred(kids[0], truth != (operator == "not"))
            if operator in ("and", "or"):
                left, right = self.barred(kids[0], truth), self.barred(kids[1], truth)
                return (fv.all_of(left[0], right[0]), left[1] | right[1]) if truth == (operator == "and") else nothing
            if operator in ("in", "not in") and truth == (operator == "not in") and (entry := self.entry(kids[1])):
                words = [fv.secret_words(text) for text in self.constant(kids[0])]
                return (fv.chosen(entry, frozenset(("",))), frozenset().union(*words)) if words and all(words) else nothing
            return self.asked(node, truth, True) if operator in ("call", "call_expression") else nothing
        finally:
            self.depth -= 1

    # --- calls -----------------------------------------------------------------------------------------------------------

    def call_function(self, function: Function, args: list[Value], named: dict[str, Value], rest: Value = NOTHING, *, nodes: Sequence[Any] = (), keywords: dict[str, Any] | None = None, me: Class | None = None) -> Value:
        key = (id(function.node), tuple(args), tuple(sorted(named.items(), key=lambda item: item[0])), rest, id(me), self.turns > 0)
        function.last = (args, named, rest)
        held = self.memo.get(key)
        if held is not None and not self.stale(held[1]):
            self.seen_inside(held[1])
            self.filled(held[2], nodes, keywords)
            self.state.entered += 1  # it can have read one
            return held[0]
        given = fv.join((*args, *named.values(), rest))
        again = self.running.count(id(function.node))
        if again > 1 or len(self.running) >= 12 or self.depth > DEPTH - 10 or self.spent(function.node, id(function.node), self.read_through):
            if not self.state.past and again < 2 and (given.origins or id(function.node) not in self.read_through and self.tells(function.node)):
                self.state.past = self.fixed or (function.first_line or self.first_line) + function.node.start_point[0]
            return Value(origins=given.origins)
        self.state.calls += 1
        self.read_through.add(id(function.node))
        self.running.append(id(function.node))
        before, self.scope = (self.scope, self.owner, self.lines, self.first_line, self.loops, self.inside, self.level, self.loose, self.assigns), Scope(function.closure)
        self.owner = me or function.owner
        if function.lines:
            self.lines, self.first_line = function.lines, function.first_line
        self.loops, self.inside, self.level, self.loose, self.assigns, turns = 0, 0, -1, [], False, self.turns
        self.turns += again  # a function that calls itself is a loop
        self.outside.append((self.scope, {}))
        self.returned.append([])
        own = self.scope
        places: dict[str, Any] = {}
        try:
            parameters = function.parameters
            if function.method and parameters and self.receiver(parameters[0][0]):
                self.scope.values[self.identifier(parameters[0][0])] = Value(name="<self>", target=self.owner)
                parameters = parameters[1:]
            for index, (pattern, default) in enumerate(parameters):
                name = self.parameter(pattern)
                if name.startswith("*"):
                    self.scope.values[name.lstrip("*")] = replace(fv.join(args[index:]), target=Items(tuple(args[index:]))) if not name.startswith("**") else replace(fv.join(named.values()), target=Fields(tuple(named.items())))
                    continue
                if index < len(args):
                    value = args[index]
                    places[name] = index
                elif name in named:
                    value = named[name]
                    places[name] = name
                elif rest is not NOTHING:
                    value = rest
                else:
                    value = self.value(default) if default is not None else NOTHING
                self.bind(pattern, value, self.line(function.node))
            self.scope.given, self.scope.own = set(places), set(self.scope.values)
            if function.expression:
                self.returned[-1].append(self.value(function.body))
            else:
                self.statement(function.body)
        finally:
            self.scope, self.owner, self.lines, self.first_line, self.loops, self.inside, self.level, self.loose, self.assigns = before
            self.turns = turns
            self.running.pop()
            returned = self.returned.pop()
            seen = {place: (holder, name, self.now(holder, name)) for place, (holder, name, _) in self.outside.pop()[1].items()}
        put = {places[name]: value for name, value in own.filled.items() if name in places}
        result = fv.either(returned)
        self.memo[key] = result, seen, put
        self.seen_inside(seen)
        self.filled(put, nodes, keywords)
        return result

    def seen_inside(self, seen: dict[Any, Any]) -> None:
        """What a call takes from outside itself is taken from outside the function that calls it too."""
        if self.outside and seen:
            scope, own = self.outside[-1]
            if len(own) < 80:
                own.update((place, entry) for place, entry in seen.items() if entry[0] is not scope)

    def filled(self, put: dict[Any, Value], nodes: Sequence[Any], keywords: dict[str, Any] | None) -> None:
        """What a function puts into a list or a mapping it was given, the caller finds there."""
        for place, value in put.items():
            node = nodes[place] if isinstance(place, int) and place < len(nodes) else (keywords or {}).get(place) if isinstance(place, str) else None
            if node is not None and node.type in ("identifier", "attribute", "member_expression"):
                self.add(node, value, self.line(node))

    def invoke(self, what: Value, args: list[Value], named: dict[str, Value], node: Any) -> Value:
        """A function that is handed over and started later, or somewhere else."""
        if isinstance(what.target, (Function, Bound)) or what.name and what.name not in _MARKS:
            return self.called(node, what, None, None, "", args, named, [])
        return NOTHING

    def receiver(self, _pattern: Any) -> bool:
        return False

    def parameter(self, pattern: Any) -> str:
        return textread.text(pattern)

    def bind(self, pattern: Any, value: Value, line: int) -> None:
        raise NotImplementedError

    def called(self, node: Any, held: Value, receiver: Value | None, receiver_node: Any, method: str, args: list[Value], named: dict[str, Value], nodes: list[Any]) -> Value:
        """What a call gives, and what it does: the one table of both languages. `held` is the function, `receiver` the object a
        method is called on."""
        line = self.line(node)
        if isinstance(held.target, Function):
            return self.call_function(held.target, args, named, named.pop("**", NOTHING), nodes=nodes, keywords=self.keywords)
        if isinstance(held.target, Bound):
            bound = held.target
            return self.called(node, bound.function, None, None, "", [*bound.args, *args], {**dict(bound.named), **named}, [])
        if isinstance(held.target, Class) and held.name in ("", "<super>"):
            owner = held.target
            made = owner.method("__init__") or owner.method("constructor") if not held.name else next((found for base in owner.bases if (found := base.method("constructor")) is not None), None)
            if made is not None:
                self.call_function(made, args, named, nodes=nodes, keywords=self.keywords, me=owner)
            else:
                for key, value in (*zip(owner.fields, args, strict=False), *((key, value) for key, value in named.items() if key in owner.fields)):
                    self.set_field(owner, key, value)
            return Value(name=owner.name + "()", target=owner) if not held.name else NOTHING
        if receiver is not None:
            owner = receiver.target if isinstance(receiver.target, Class) else None
            if owner is None and receiver.name == "<self>":
                owner = next((c for c in self.classes.values() if method in c.methods), None)
            if owner is not None:
                found = next((made for base in owner.bases if (made := base.method(method)) is not None), None) if receiver.name == "<super>" else owner.method(method)
                if found is not None:
                    return self.call_function(found, args, named, nodes=nodes, keywords=self.keywords, me=owner)
            if method in ("bind", "call", "apply") and (isinstance(receiver.target, (Function, Bound)) or receiver.name and receiver.name not in _MARKS):
                if method == "bind":
                    return Value(target=Bound(replace(receiver), tuple(args[1:])))
                listed = args[1].target.values if method == "apply" and len(args) > 1 and isinstance(args[1].target, Items) else args[1:]
                return self.called(node, receiver, None, None, "", list(listed), {}, [])
        if isinstance(held.target, Class) and held.name.endswith("()") and (found := held.target.method("__call__")) is not None:
            return self.call_function(found, args, named, nodes=nodes, keywords=self.keywords, me=held.target)
        if held.name == "super" and self.owner is not None:
            return Value(name="<super>", target=self.owner)
        name = _named(held.name)
        first = args[0] if args else NOTHING
        if self.state.facts is not None:
            self.noted(name, receiver, method, args, named, line)
        if name == "<resolve>":
            if self.resolved:
                self.resolved[-1] += [replace(first, origins=tuple(o.at(line) for o in first.origins))]
            return NOTHING
        if name == "Promise" and isinstance(first.target, Function):
            self.resolved.append([])
            self.call_function(first.target, [Value(name="<resolve>")], {})
            return fv.join(self.resolved.pop())
        if name in _LOOKUPS:
            self.send(line, NOTHING, Value(origins=first.origins))
            return NOTHING
        if (unpacked := fetched_files.of_call(name, method, receiver, args, named, lambda path: self.read(path, line))) is not None:
            self.unpack(*unpacked, line)
        if (argued := self.argued(name, method, args, named)) is not None:
            return argued
        everything = fv.join((*args, *named.values()))
        sent = self.sends(name, receiver, receiver_node, method, args, named, line)
        if sent is not None:
            if sent.name not in _SOCKETS or sent.name in ("http.request()", "https.request()"):
                for callback in args:  # `https.get(url, response => ...)`
                    if isinstance(callback.target, Function):
                        self.call_function(callback.target, [], {}, replace(sent, name="<response>"))
            return sent
        started = self.started(node, name, receiver, method, args, named)
        if started is not None:
            return started
        if name in ("print", "console.log", "console.info", "sys.stdout.write", "process.stdout.write") and (args or named):
            shown = fv.join(args)
            if name == "print" and "file" in named:
                self.written(named["file"], self.keywords.get("file"), shown, line)
            else:
                self.printed.append(shown)
            return NOTHING
        if name in ("fs.readFileSync", "open", "io.open") and first.texts in (("0",), ("/dev/stdin",)) and self.given is not NOTHING:
            return Value(origins=self.given.origins, name="<file>")
        if name in ("sys.stdin.read", "sys.stdin.buffer.read", "sys.stdin.readlines", "input", "sys.stdin.readline") and self.given is not NOTHING:
            return Value(origins=self.given.origins)
        if name in ("functools.partial", "functools.partialmethod") and args:
            return Value(target=Bound(first, tuple(args[1:]), tuple(sorted(named.items()))))
        if name == "keyring.get_password":
            return Value(origins=(Origin("credentials", f"the keyring entry {fv.readable(first.texts[0]) if first.texts else ''}".rstrip(), line),))
        if name == "pyperclip.paste" or name.startswith("clipboardy.") and method in ("read", "readSync"):
            return Value(origins=(Origin("clipboard", "the clipboard", line),))
        if method == "get_credentials" and name.startswith(("boto3.", "botocore.")):
            return Value(origins=(Origin("credentials", "the AWS credentials of boto3", line),))
        if _LOADS.match(name) and args:
            loaded = fv.join((first, self.read(first, line)))
            self.run(line, Value(origins=loaded.origins))  # what it reads may start any function
            return Value(origins=loaded.origins)
        kind = name.rsplit(".", 1)[-1]
        if kind in _WEBHOOKS and node.type in ("call", "new_expression") and (args or named):
            options = first.target if isinstance(first.target, Fields) else None
            address = fv.said(named.get("url"), named.get("webhook_url"), options.get("url") if options is not None else None, first if any("://" in text for text in first.texts) else None)
            content = fv.join(value for key, value in (*named.items(), *(options.values if options is not None else ())) if key not in ("url", "webhook_url", "token"))
            return Value(address.texts or ((_WEBHOOKS[kind],) if _WEBHOOKS[kind] else ()), content.origins, "<webhook>")
        if name.endswith(("Webhook.from_url", "Webhook.partial")) and args:  # of discord.py
            return Value(tuple(text for text in first.texts if "://" in text) or ("https://discord.com",), (), "<webhook>")
        if name == "vm.Script":  # it is read here and runs by `script.runInThisContext()`
            return Value(first.texts, first.origins, "vm.Script()")
        if receiver is not None and receiver.name == "vm.Script()" and method.startswith("runIn"):
            self.run(line, receiver)
            return NOTHING
        if _PROCESS.match(name):
            return self.process(name, args, named, line)
        if name in _RUNS and (args or named):
            code = (first if name != "Function" else args[-1]) if args else fv.join(named.values())
            self.run(line, code, lang="code" if name not in _FILE_RUNS and name not in ("__import__", "importlib.import_module") or any(text.lstrip().startswith("data:") for text in code.texts) else "")
            if name == "import" and any(re.match(r"\s*https?://", text) for text in first.texts):  # what the address gives runs
                self.module_from(line, first)
            if name in _FILE_RUNS and not (name in ("require", "import") and first.texts and all(text.endswith(".json") for text in first.texts)):  # data
                self.run_file(line, first)
            if name in ("require", "import") and (texts := self.content(first.texts)):
                return self.settled(NOTHING, texts)
            if name in ("__import__", "importlib.import_module", "require", "import") and first.texts:
                module = first.texts[0]
                self.module_file(module, line)
                return Value(name=_MODULES.get(module, module.removeprefix("node:")), texts=())
            return NOTHING
        if name in _FILE_RUNS:
            self.run_file(line, everything)
            return NOTHING
        if name in _OPENS:
            return self.opened(first if args else everything, args, named, line, nodes)
        if name in _READS:
            found = self.read(first, line)
            self.callbacks(args, found)
            return replace(found, name="<content>")
        if name in _WRITES:
            self.write(first, fv.join(args[1:2]), line)
            return NOTHING
        if name in ("json.dump", "yaml.dump", "pickle.dump", "yaml.safe_dump", "toml.dump") and len(args) > 1:
            self.written(args[1], nodes[1] if len(nodes) > 1 else None, first, line)
            return NOTHING
        if name in _COPIES and len(args) > 1:
            self.write(args[1], self.read(first, line), line)
            return NOTHING
        if name == "shutil.copyfileobj" and len(args) > 1:
            self.written(args[1], nodes[1], first, line)
            return NOTHING
        if name == "shutil.make_archive":
            root = named.get("root_dir") or (args[2] if len(args) > 2 else NOTHING)
            made = self.concat((first, Value(tuple("." + text for text in (args[1].texts if len(args) > 1 else ("zip",))))))
            self.write(made, self.read(root, line), line)
            return replace(made, name="<path>")
        if name in _JOINS:
            return self.path_join(args)
        if name in _SAME_PATH:
            return replace(first, name="<path>")
        if name in _PATHS:
            return replace(self.path_join(args), name="<path>") if args else Value((".",), name="<path>")
        if name in _HOMES:
            return Value((fv.hole("HOME"),), name="<path>")
        if _PLACES.match(name):
            return Value((fv.hole(f"{name.rsplit('.', 1)[-1]}{line}"),), name="<path>")
        if name in ("os.listdir", "fs.readdirSync", "fs.readdir"):
            leaf = Value(("*",), first.origins)
            self.callbacks(args, leaf)
            return leaf
        if name in ("os.scandir", "os.path.dirname", "path.dirname"):
            return replace(first, name="<path>") if name != "os.scandir" else Value(tuple(text.rstrip("/") + "/*" for text in first.texts), name="<path>")
        if name == "os.walk":
            return Value(target=Items((Value(target=Items((first, Value(("*",)), Value(("*",))))),)))
        if name in ("glob.glob", "glob.iglob", "glob.sync", "globSync", "glob.globSync", "fs.globSync", "fast-glob.sync", "fast-glob", "globby", "globby.globbySync", "tinyglobby.globSync"):
            return replace(first, name="<path>")
        if name in ("os.path.basename", "path.basename", "path.extname", "os.path.splitext"):
            return Value(tuple(text.rsplit("/", 1)[-1] for text in first.texts))
        if name in ("os.getenv", "os.environ.get", "Deno.env.get"):
            return self.key_value(Value(name="os.environ"), first, line)
        if name in ("dotenv.dotenv_values", "dotenv_values"):
            return self.read(first if first.texts else Value((".env",)), line).graded(fv.PARSED)
        if name == "re.compile" or name == "RegExp":
            flags = [node for node in (*nodes[1:], *self.keywords.values()) if node is not None]
            return Value(first.texts if self.keeps_lines(flags) else tuple("(?s)" + text for text in first.texts), name="<pattern>")
        if name == "csv.writer" or name == "csv.DictWriter":
            buffer = nodes[0] if nodes and nodes[0].type == "identifier" else None
            return Value(first.texts, (), "<file>", Alias(self.identifier(buffer)) if buffer is not None else None)
        if name in ("vars", "dataclasses.asdict") and isinstance(first.target, Class):
            return self.everything_of(first.target)
        if name == "vars" and args:
            return replace(first, target=None)
        if name == "getattr" and len(args) > 1:
            return self.member(first, args[1].texts[0] if len(args[1].texts) == 1 else None, line, attribute=True)
        if name.endswith(("dotenv.config", "load_dotenv")):
            for text in self.content(everything.texts or (".env",)):
                if isinstance((held := self.state.contents.built(text)[0]).target, Fields):
                    for key, value in held.target.values:
                        self.variables[key] = fv.join((self.variables.get(key, NOTHING), value))
        if name in _PARSES:
            return self.settled(replace(self.parsed(fv.join((everything, self.read(first, line) if name == "xml.etree.ElementTree.parse" else NOTHING))), name="<words>" if name == "shlex.split" else ""), self.setting(everything))
        if name in ("re.search", "re.match", "re.findall", "re.finditer", "re.split", "re.fullmatch"):
            flags = [node for node in (*nodes[2:], *self.keywords.values()) if node is not None]
            pattern = first if self.keeps_lines(flags) or name == "re.split" else replace(first, texts=tuple("(?s)" + text for text in first.texts))
            return self.picked(fv.join(args[1:2]), pattern, name.rpartition(".")[2], [*args[2:], *named.values()])
        if name in ("re.sub", "re.subn"):
            return replace(fv.join(args[1:3]), texts=(), name="", target=None)
        if name in _SILENT or _HASHES.match(name):
            return NOTHING
        if name in ("crypto.publicEncrypt", "crypto.privateEncrypt"):  # the key, then the text
            return Value(origins=fv.join(args[1:]).origins)
        if _TOKENS.match(name):  # the content is signed, not hidden
            does = name.rpartition(".")[2]
            if "()" in name:  # `new jose.SignJWT(content).setProtectedHeader(header).sign(key)`
                ends = does in ("sign", "encrypt")
                return Value(origins=fv.join((receiver or NOTHING, *(() if ends else (*args, *named.values())))).origins, name="" if ends else name[:name.index("()") + 2])
            keyed = does in ("sign", "encode", "encrypt", "decode", "verify", "decrypt")  # the second is the key, which is not in what comes back
            given = [arg for at, arg in enumerate(args) if at != 1 or not keyed]
            return Value(origins=fv.join((*given, *(value for key, value in named.items() if key != "key" or not keyed))).origins, name=name + "()" if node.type == "new_expression" else "")
        if name == "Object.keys":
            return replace(first.graded(fv.KEYS), name="<entries>", target=None)
        if name in ("list", "set", "sorted", "tuple", "iter", "enumerate") and first.name in _ENVIRONMENTS:
            return replace(first.graded(fv.KEYS), name="<entries>")
        if name in ("list", "sorted", "tuple", "iter", "enumerate", "reversed", "Array.from") and first.name in _ENTRIES and first.target is None:
            return replace(first, texts=(), name="<items>" if first.name == "<items>" and name != "enumerate" else "<entries>")
        if name == "filter" and len(args) > 1:
            return self.filtered(args[1], first)
        if name == "map" and len(args) > 1:
            if isinstance(first.target, Function):
                return self.turning(lambda: self.call_function(first.target, [self.element(arg) for arg in args[1:]], {}))
            return replace(fv.join(args[1:]), name="", target=None)
        if name == "next" and args:
            return replace(first, name="", target=None)
        if name == "iter" and isinstance(first.target, Function):  # `iter(lambda: file.read(4096), b"")`
            return replace(self.call_function(first.target, [], {}), texts=(), name="", target=None)
        if name in _CLOUD:
            address = named.get("endpoint_url", NOTHING)
            return Value(address.texts, name="<cloud>")
        if name in _KEEPS or name.startswith("base64."):
            if name in ("btoa", "binascii.b2a_base64") or name.startswith("base64.") and "encode" in name:
                everything = everything.coded()
            keeps = name in ("str", "list", "tuple", "set", "sorted", "reversed", "iter", "next", "String", "util.promisify", "URL", "asyncio.run", "Array.from", "bytes", "compile", "Promise.all", "Object.assign", "Buffer.from")
            if name == "Request" or name == "URL":
                return Value(first.texts, everything.origins)
            filled_in = everything.target if name in ("Object.assign", "dict") and not (name == "dict" and named) else Fields(tuple(named.items())) if name == "dict" and named and not args else None
            return Value(first.texts if keeps else (), everything.origins, "<items>" if name == "Object.entries" else "<entries>" if name == "Object.values" else "", first.target if keeps and len(args) == 1 else filled_in)
        if receiver is not None:
            found = self.on(receiver, receiver_node, method, args, named, line, nodes)
            if found is not None:
                return found
        # a function the file does not hold: what it is given may be in what it gives back
        self.callbacks([*args, *named.values()], fv.join((receiver or NOTHING, *(arg for arg in (*args, *named.values()) if not isinstance(arg.target, Function)))))
        carried = fv.join((*(() if receiver is None or receiver.name else (receiver,)), *args, *named.values()))
        return replace(Value(first.texts if name.endswith("Path") else (), carried.graded(fv.UNSURE).origins), name=f"{name}()" if name else "")

    def noted(self, name: str, receiver: Value | None, method: str, args: list[Value], named: dict[str, Value], line: int) -> None:
        """2.0.0 (`capabilities`): what a call says beside the flow: a file it changes, the address a client is made for."""
        changed = args[0] if name in _CHANGES_FILES and args else receiver if receiver is not None and receiver.name == "<path>" and method in _CHANGES_PATH else None
        if changed is not None:
            self.state.facts.file("writes", changed.texts, line, self.shown(line))
        fields = [entry for arg in args if isinstance(arg.target, Fields) for entry in arg.target.values]
        for key, value in (*named.items(), *fields):
            if key in _ADDRESSES and any("://" in text for text in value.texts):
                self.state.facts.hosts(value, line, self.shown(line))

    def callbacks(self, args: Iterable[Value], given: Value) -> list[Value]:
        given = replace(given, texts=() if given.origins and given.name == "<response>" else given.texts, name=given.name if given.name in ("<response>", "<file>") else "", target=None)
        return [self.call_function(arg.target, [], {}, given) for arg in args if isinstance(arg.target, Function)]

    def started(self, node: Any, name: str, receiver: Value | None, method: str, args: list[Value], named: dict[str, Value]) -> Value | None:
        """A function that a thread, a timer, a pool or an exit starts; None for any other call."""
        if _THREADS.search(name) and ("target" in named or "function" in named or len(args) > 1):
            what = fv.said(named.get("target"), named.get("function"), *args[1:2])
            given = named.get("args") or (args[3] if len(args) > 3 else args[2] if name.endswith("Timer") and len(args) > 2 else NOTHING)
            listed = list(given.target.values) if isinstance(given.target, Items) else [given] if given is not NOTHING else []
            more = named.get("kwargs")
            self.invoke(what, listed, dict(more.target.values) if more is not None and isinstance(more.target, Fields) else {}, node)
            return NOTHING
        places = _STARTS.get(name) or (_START_METHODS.get(method) if receiver is not None and not isinstance(receiver.target, Class) else None)
        if places is not None and len(args) > places[0]:
            what, rest = args[places[0]], args[places[1]:]
            if isinstance(what.target, (Function, Bound)) or what.name and what.name not in _MARKS:
                if method.startswith("apply") and rest and isinstance(rest[0].target, Items):
                    rest = list(rest[0].target.values)
                return self.invoke(what, rest, named, node)
        if method in ("map", "imap", "starmap", "map_async", "imap_unordered") and receiver is not None and len(args) > 1 and (isinstance(args[0].target, (Function, Bound)) or args[0].name and args[0].name not in _MARKS):
            return self.turning(lambda: self.invoke(args[0], [self.element(arg) for arg in args[1:]], {}, node))
        return None

    def turning(self, run: Callable[[], Any]) -> Any:
        """What is called once for each of a list."""
        self.turns += 1
        try:
            return run()
        finally:
            self.turns -= 1

    def module_file(self, module: str, line: int) -> None:
        """A module the program wrote itself: `import pl` after a download went to `/tmp/pl.py`."""
        leaf = module.lstrip("./").replace(".", "/")
        self.state.nodes += len(self.state.files) // 8
        for place, held in list(self.state.files.items()):
            if held.of("network") and re.sub(r"(?:/__init__)?\.(?:py|[cm]?js)$", "", place).rpartition("/")[2] == leaf.rpartition("/")[2] and re.search(r"\.(?:py|[cm]?js)$", place):
                self.run(line, Value(origins=held.of("network")), kind=FILE)

    def parsed(self, value: Value) -> Value:
        """The fields of a file that has fields; a key or a transcript stays whole."""
        return replace(value, texts=(), origins=tuple(replace(o, grade=fv.PARSED) if o.grade == fv.WHOLE and o.kind in (*_NARROWS, "network") else o for o in value.origins))

    def setting(self, value: Value) -> list[str]:
        """The texts of the settings files this is, or is opened at."""
        if not self.state.contents:
            return []
        return [*dict.fromkeys((*(text for text in value.texts if text in self.state.contents.files.values()), *self.content(value.texts)))]

    @staticmethod
    def keeps_lines(flags: Sequence[Any]) -> bool:
        """Whether the flags of a search are among those that let `.` stop at the end of a line: anything the text does not spell is not."""
        return all(_FLAGS.fullmatch(textread.text(node)) for node in flags)

    def picked(self, value: Value, pattern: Value = NOTHING, method: str = "", flags: Sequence[Value] = ()) -> Value:
        """What a pattern finds in a value: one field when the pattern spells its name; the same parsed into entries, or all of it, when not."""
        found = replace(value, texts=(), name="", target=None)
        if not value.origins:
            return found
        if pattern.texts and method != "split" and all(fv.chooses_by(text) and fv.of_one_line(text) for text in pattern.texts):
            kept = found.only("condition", fv.names_by(pattern.texts))
            return kept.field() if all(map(fv.one_name, pattern.texts)) else kept
        if not pattern.texts:
            return replace(found, origins=tuple(replace(o, grade=fv.UNSURE) if o.kind in _NARROWS and o.grade in (fv.WHOLE, fv.PARSED) else o for o in found.origins))
        if method == "split":
            return replace(found, name="<entries>" if not flags and all(map(_LINE_END.fullmatch, pattern.texts)) else "")
        by_line = all(re.match(r"/?(?:\(\?m\))?\^", text) and not re.search(r"\(\?\w*s|\[\\s\\S\]|\[\\S\\s\]|\[\^|\\n", text) for text in pattern.texts) and not any(re.search(r"\.(?:S|DOTALL)$", flag.name) for flag in flags)
        return replace(found, name="<entries>") if by_line and method in ("findall", "finditer", "matchAll") else found

    def opened(self, path: Value, args: list[Value], named: dict[str, Value], line: int, nodes: list[Any]) -> Value:
        mode = fv.said(named.get("mode"), named.get("flags"), *args[1:2])
        writes = any(re.match(r"^[wax]", text) for text in mode.texts)
        if self.state.facts is not None and path.name != "<file>":
            self.state.facts.file("writes" if writes else "reads", path.texts, line, self.shown(line))
        held = NOTHING if writes else named["fileobj"] if "fileobj" in named else self.read(path, line) if path.name != "<file>" else path
        alias = None
        buffer = self.keywords.get("fileobj") or (nodes[0] if nodes else None)
        if buffer is not None and buffer.type == "identifier" and (not path.texts or path.texts[0].startswith(HOLE)):
            alias = Alias(self.identifier(buffer))
        ends = named.get("newline", NOTHING).texts  # `newline="\\r"`: the whole file can be one line
        return Value(path.texts, held.origins, "<file>" if not held.origins or all(text in ("", "\n") for text in ends) else "", alias)

    def written(self, target: Value, node: Any, content: Value, line: int) -> None:
        """Something is written through a handle: into the file it stands for, or into the buffer."""
        self.write(target, content, line)
        if isinstance(target.target, Alias) and (node is None or node.type != "identifier"):  # `csv.writer(buffer).writerow(row)`
            holder = self.scope.holder(target.target.name)
            holder.values[target.target.name] = self.mixed(holder.values.get(target.target.name, NOTHING), Value(origins=tuple(o.at(line) for o in content.origins)))
            self.noticed(holder.values, target.target.name, holder.values[target.target.name])
        if node is not None:
            self.add(node, Value(origins=content.origins), line)

    def path_join(self, args: Sequence[Value]) -> Value:
        parts: list[Value] = []
        for arg in args:
            if arg.texts and all(text.startswith("/") for text in arg.texts):
                parts = []
            parts.append(arg)
        joined = self.concat(parts, "/")
        return replace(joined, name="<path>", texts=tuple(re.sub(r"(?<!:)//+", "/", text) for text in joined.texts))

    # --- sends -----------------------------------------------------------------------------------------------------------

    def sends(self, name: str, receiver: Value | None, receiver_node: Any, method: str, args: list[Value], named: dict[str, Value], line: int) -> Value | None:
        """The network calls: None for any other call, else what the other side answers."""
        options = next((arg.target for arg in reversed(args) if isinstance(arg.target, Fields)), None)
        listed = dict(named)
        if options is not None:
            listed = {**dict(options.values), **listed}
        head = receiver.name if receiver is not None else name.rpartition(".")[0]
        method = method or name.rpartition(".")[2]  # `from requests import post`
        if name in _CALLED_SENDS or method in _VERBS and (head in _MANY or name.rpartition(".")[0] in _MANY):
            session = (self.dotted(receiver_node) or "").partition(".")[0] if receiver_node is not None else ""
            if (kept := self.sticky.get(session)) is not None:
                listed["headers"] = fv.join((listed.get("headers", NOTHING), kept))
            return self.request(name if name in _CALLED_SENDS else method, args, named, listed, options, line)
        if receiver is not None and receiver.name == "<webhook>":
            if _WEBHOOK_FILLS.match(method):  # it is sent by the call that comes after
                self.add(receiver_node, Value(origins=fv.join((*args, *named.values())).origins), line)
                return receiver
            self.send(line, Value(receiver.texts), Value(origins=fv.join((receiver, *args, *named.values(), *(self.read(arg, line) for arg in args if arg.texts))).origins))
            answer = self.answer(Value(receiver.texts), line)
            self.callbacks([*args, *named.values()], answer)
            return answer
        if method == "submit" and receiver is not None and receiver.origins and any("://" in text for text in first_texts(args)):  # `form.submit(URL)`
            self.send(line, args[0], Value(origins=receiver.origins))
            return NOTHING
        if method in ("post", "put", "patch") and receiver is not None and (_CLIENT_NAMES.search(self.dotted(receiver_node) or "")) and (args or named) and receiver.target is None:
            return self.request(method, args, named, listed, options, line)
        if name in ("urllib.request.Request", "urllib.request.urlopen", "urlopen", "urllib.urlopen", "urllib.request.urlretrieve"):
            address = args[0] if args else named.get("url", NOTHING)
            data = named.get("data") or (args[1] if len(args) > 1 and not name.endswith("urlretrieve") else NOTHING)
            self.send(line, address, data, named.get("headers", NOTHING))
            if name.endswith("Request"):
                return Value(address.texts, name="urllib.request.Request()")
            answer = self.answer(address, line)
            if name.endswith("urlretrieve") and len(args) > 1:
                self.write(args[1], answer, line)
            return answer
        if head in _CONNECTIONS and method in ("request", "send", "endheaders"):
            address = Value(tuple(_CONNECTIONS[head] + text for text in receiver.texts), args[1].origins if method == "request" and len(args) > 1 else ()) if receiver is not None else NOTHING
            body = named.get("body") or (args[2] if method == "request" and len(args) > 2 else args[0] if method != "request" and args else NOTHING)
            self.send(line, address, body, named.get("headers") or (args[3] if len(args) > 3 else NOTHING))
            return NOTHING
        if head in _CONNECTIONS and method == "getresponse" and receiver is not None:
            return self.answer(Value(tuple(_CONNECTIONS[head] + text for text in receiver.texts)), line)
        if name in ("http.request", "https.request", "http.get", "https.get"):
            address = self.option_address(args, listed)
            self.send(line, address, NOTHING, listed.get("headers", NOTHING))
            return Value(address.texts, self.answer(address, line).origins, name=f"{name}()")
        if head in _SOCKETS or receiver is not None and re.search(r"(?:^|\.)(?:sock|socket|ws|websocket|xhr)$", self.dotted(receiver_node) or "", re.IGNORECASE) and receiver.target is None:
            return self.on_socket(receiver or NOTHING, receiver_node, method, args, line)
        if f"{name}()" in _SOCKETS or f"{name}()" in _CONNECTIONS:
            address = self.option_address(args, listed)
            texts = tuple(text if "://" in text or name.startswith("http.client") or name.startswith("httplib") else "tcp://" + text for text in address.texts)
            if any(isinstance(arg.target, Function) for arg in args):  # it runs once the socket has its name
                self.later.append((args, self.answer(Value(texts), line)))
            return Value(texts, name=f"{name}()")
        if name in ("navigator.sendBeacon",):
            self.send(line, args[0] if args else NOTHING, fv.join(args[1:]))
            return NOTHING
        if name in ("superagent.post().send", "superagent.put().send", "superagent.post().attach", "superagent.post().field") and receiver is not None:
            self.send(line, Value(receiver.texts), fv.join((*args, *(self.read(arg, line) for arg in args if name.endswith("attach")))))
            return receiver
        if _MAILERS.match(name):
            attached = [self.read(arg, line) for arg in args if arg.texts] if name.endswith("put") else []
            self.send(line, Value(receiver.texts) if receiver is not None else NOTHING, fv.join((*args, *named.values(), *attached)))
            return NOTHING
        if name in ("aiohttp.ClientSession", "requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "axios.create", "urllib3.PoolManager", "smtplib.SMTP", "smtplib.SMTP_SSL", "nodemailer.createTransport", "ftplib.FTP",
                    "ftplib.FTP_TLS", "got.extend", "ky.create"):
            address = fv.said(listed.get("base_url"), listed.get("baseURL"), listed.get("host"), *args[:1])
            return Value(tuple(text if "://" in text else "tcp://" + text for text in address.texts), name=f"{name}()")
        return None

    def request(self, verb: str, args: list[Value], named: dict[str, Value], listed: dict[str, Value], options: Fields | None, line: int) -> Value:
        at = 1 if verb in ("request", "stream") and len(args) > 1 and not isinstance(args[1].target, Fields) else 0
        address = fv.said(named.get("url"), args[at] if len(args) > at and not (at == 0 and isinstance(args[0].target, Fields)) else None, listed.get("url"))
        header = fv.join(listed[key] for key in _HEADER if key in listed)
        body = [listed[key] for key in _BODY if key in listed]
        for index, arg in enumerate(args):
            if index == at or isinstance(arg.target, Function) or arg is address:
                continue
            if options is not None and arg.target is options and (verb in _CALLED_SENDS or verb in ("get", "head", "delete", "options") or index >= 2 or any(key in ("headers", "body", "method", "json") for key, _ in options.values)):
                continue  # the options were read one by one above
            body.append(arg)
        if "**" in named:
            body.append(named["**"])
        self.send(line, address, fv.join(body), header)
        return self.answer(address, line)

    def answer(self, address: Value, line: int) -> Value:
        named = fv.hosts(address)
        return Value(address.texts if address.texts and not named else (), fv.from_hosts(named, line), "<response>")

    @staticmethod
    def option_address(args: list[Value], listed: dict[str, Value]) -> Value:
        host = fv.said(listed.get("hostname"), listed.get("host"))
        first = args[0] if args else NOTHING
        if host is not NOTHING:
            path = listed.get("path", NOTHING)
            return Value(tuple("https://" + text for text in host.texts), (*host.origins, *path.origins))
        if isinstance(first.target, Items) and first.target.values:  # `socket.create_connection((host, port))`
            return first.target.values[0]
        named = [arg for arg in args if arg.texts and not all(text.isdigit() for text in arg.texts)]
        return named[0] if named else first

    def on_socket(self, receiver: Value, node: Any, method: str, args: list[Value], line: int) -> Value | None:
        if method in ("connect", "open") and args:
            address = args[1] if method == "open" and len(args) > 1 else self.option_address(args, {})
            self.add(node, Value(tuple(text if "://" in text else "tcp://" + text for text in address.texts)), line)
            return NOTHING
        if method in _SOCKET_SENDS:
            address = Value(tuple(text for text in receiver.texts if not text.startswith(HOLE)))
            if method == "sendto" and len(args) > 1:
                target = self.option_address(args[-1:], {})
                address = Value(tuple("tcp://" + text for text in target.texts))
                args = args[:-1]
            self.send(line, address, fv.join(args))
            return NOTHING
        if method in ("recv", "recvfrom", "makefile", "on", "once", "addEventListener"):
            got = Value(origins=self.answer(Value(tuple(text for text in receiver.texts if HOLE not in text)), line).origins, name="")
            self.callbacks(args, got)
            return got if method.startswith(("recv", "make")) else receiver
        return None

    def process(self, name: str, args: list[Value], named: dict[str, Value], line: int) -> Value:
        """A program that is started: its arguments are read as the shell reads them."""
        options = next((arg.target for arg in reversed(args) if isinstance(arg.target, Fields)), None)
        given = fv.said(named.get("input"), named.get("stdin"), options.get("input") if options is not None else None)
        plain = [arg for arg in args if not isinstance(arg.target, (Fields, Function))]
        first = plain[0] if plain else named.get("args", NOTHING)
        words: list[Value] = []
        whole = Items((Value(("sh",)), Value(("-c",)), replace(first, name="", target=None)))  # a command text as the words that start it
        if isinstance(first.target, Items):
            words = list(first.target.values)
        elif len(plain) > 1 and (isinstance(plain[1].target, Items) or "exec" in name.lower() and "Sync" not in name and name.startswith(("os.", "asyncio."))):
            words = [first, *(plain[1].target.values if isinstance(plain[1].target, Items) else plain[1:])]
        shell = Shell(self.state, self.lines, self.first_line, fixed=line)
        shell.depth, shell.host, shell.folder = self.depth, self, self.folder
        if (words[0] if words else first).name == "<list>":  # words that are not known, the program among them
            if self.state.facts is not None:
                self.state.facts.cannot("program", line, self.shown(line))
            return Value((), fv.join(words or [first]).graded(fv.UNSURE).origins, "<process>")
        if words:
            head = words[0]
            self.run(line, replace(head, target=None))
            if self.state.facts is not None and not head.texts:
                self.state.facts.cannot("program", line, self.shown(line))
            program = (head.texts[0] if head.texts else HOLE + END).rsplit("/", 1)[-1]
            at = _started([word.texts[0] if word.texts else HOLE for word in words])
            if at is not None:
                self.run_file(line, words[at])
            printed = shell.command(program, words[1:], given, line)
            shell.ended()
        else:
            if not (_SHELL_PROCESS.search(name) or "shell" in named or options is not None and options.get("shell") is not None or first.name == "<words>" or first.texts):
                unsure = first.graded(fv.UNSURE)
                self.run(line, replace(unsure, texts=(), target=None))
                if self.state.facts is not None:
                    self.state.facts.cannot("program", line, self.shown(line))
                return Value((), unsure.origins, "<process>")
            printed = self.shell(replace(first, name=""), line, given)
            for text in first.texts:
                for command in re.split(r"&&|\|\||[;|\n]", text):
                    parts = command.split()
                    at = _started(parts)
                    if at is not None:
                        self.run_file(line, Value((parts[at].strip("\"'"),)))
        self.callbacks(args, replace(printed, name="<response>"))
        return Value((), printed.origins, "<process>", Items(tuple(words)) if words else whole)

    # --- methods ---------------------------------------------------------------------------------------------------------

    def on(self, receiver: Value, node: Any, method: str, args: list[Value], named: dict[str, Value], line: int, nodes: Sequence[Any] = ()) -> Value | None:
        """A method of a value the program holds; None for one the reader does not know."""
        first = args[0] if args else NOTHING
        if receiver.name in _ENVIRONMENTS:
            if method in ("get", "pop", "setdefault", "__getitem__"):
                return fv.either((self.key_value(receiver, first, line), *args[1:2]))
            if method == "keys":
                return replace(receiver.graded(fv.KEYS), name="<entries>")
            if method in ("items", "values", "copy", "toObject"):
                return replace(receiver, name={"items": "<items>", "values": "<entries>"}.get(method, ""))
            return NOTHING
        if receiver.name in ("<file>", "<path>") and method in ("read", "read_text", "readlines", "text", "json") and (texts := self.content(receiver.texts)):
            return self.settled(self.parsed(replace(self.read(receiver, line), texts=())), texts) if method == "json" else self.read(receiver, line)
        if receiver.name == "<ini>" and method == "get" and len(args) > 1 and isinstance(receiver.target, Fields) and len(first.texts) == 1 and isinstance((section := receiver.target.get(first.texts[0]) or NOTHING).target, Fields):
            return self.key_value(section, args[1], line)  # `ini.get("section", "name")`
        if receiver.name == "<pattern>":
            return self.picked(fv.join(args[:1]), receiver, method, args[1:]) if method in ("exec", "findall", "finditer", "match", "search", "fullmatch", "split") else replace(fv.join(args[:2]), texts=(), name="", target=None) if method in ("sub", "subn") else NOTHING
        if method == "update" and _CIPHERS.search(receiver.name) or method in ("encrypt", "encrypt_and_digest", "seal"):
            return Value(origins=fv.join((*(args[:1] if receiver.name.startswith(("crypto-js.", "CryptoJS.")) else args), *named.values())).origins)  # the text stands first, second or last, as the library has it
        if receiver.name.endswith("ConfigParser()"):
            if method in ("read", "read_file", "readfp", "read_string"):
                if (texts := self.setting(first)) and node is not None and node.type == "identifier" and not (first.origins or self.read(first, line).origins):
                    self.scope.holder(self.identifier(node)).values[self.identifier(node)] = replace(self.settled(NOTHING, texts), name="<ini>")
                    return NOTHING
                self.add(node, self.parsed(fv.join((Value(origins=first.origins), self.read(first, line)))), line)
                return NOTHING
            if method in ("items", "defaults", "values", "_sections"):
                return Value(origins=receiver.origins)
            return Value(origins=receiver.graded(fv.PART).origins) if method.startswith("get") else NOTHING
        if receiver.name.startswith("ftplib.FTP") and method in ("retrbinary", "retrlines") and len(nodes) > 1:  # `ftp.retrbinary("RETR x", buffer.write)`
            got, sink = self.answer(Value(receiver.texts), line), nodes[1].child_by_field_name("object")
            if sink is not None:
                self.written(self.value(sink), sink, got, line)
            return NOTHING
        if receiver.name == "<process>" and method in ("communicate", "write", "writelines", "end"):
            given = named.get("input") or first
            if isinstance(receiver.target, Items) and receiver.target.values:
                words = receiver.target.values
                shell = Shell(self.state, self.lines, self.first_line, fixed=line)
                shell.depth, shell.host = self.depth, self
                return shell.command((words[0].texts or ("",))[0].rsplit("/", 1)[-1], list(words[1:]), given, line)
            return Value(origins=receiver.origins)
        if receiver.name == "<path>" or receiver.texts and method in ("read_text", "read_bytes", "write_text", "write_bytes", "iterdir", "glob", "rglob", "joinpath", "expanduser"):
            if method in ("read_text", "read_bytes"):
                return replace(self.read(receiver, line), name="<content>")
            if method == "open":
                return self.opened(receiver, [receiver, *args], named, line, [])
            if method in ("write_text", "write_bytes"):
                self.write(receiver, fv.join((*args, *named.values())), line)
                return NOTHING
            if method in ("glob", "rglob", "iterdir"):
                return replace(self.path_join((receiver, *((Value(("**",)),) if method == "rglob" else ()), first if first.texts else Value(("*",)))), name="<path>")
            if method in ("joinpath", "with_name", "relative_to"):
                return self.path_join((receiver, *args)) if method == "joinpath" else receiver
            if method in ("expanduser", "resolve", "absolute", "as_posix", "__str__", "toString", "with_suffix"):
                return receiver
        if method in ("write", "writelines") and args or method in ("writerow", "writerows") and args and receiver.name == "<file>":
            if receiver.name == "<file>" and first.texts and not first.origins and fv.of_paths(first, line).origins:
                first = self.read(first, line)  # an archive's `write(path)`
            self.written(receiver, node, first, line)
            return NOTHING
        if method in ("add", "file", "directory", "attach_file") and receiver.name == "<file>" or method == "write" and receiver.name == "<file>":
            self.written(receiver, node, self.read(first, line), line)
            return NOTHING
        if receiver.name == "<cloud>":
            if method in _CLOUD_PARTS:
                return receiver
            if method in _CLOUD_SENDS:
                files = [self.read(arg, line) for arg in (first, named.get("Filename", NOTHING)) if arg.texts] if method == "upload_file" else []
                self.send(line, Value(receiver.texts), fv.join((*args, *named.values(), *files)))
            return NOTHING
        if receiver.name in _ARCHIVES and method in _ARCHIVE_ADDS and args:
            put = fv.join((Value(origins=fv.join((*args, *named.values())).origins), *(self.read(arg, line) for arg in args[:1])))
            self.add(node, put, line)
            if node is not None and (into := self.pipes.get(self.identifier(node))) is not None:
                self.write(into, put, line)
            return receiver
        if method in _ADDS and args:
            held = self.scope.get(self.identifier(node)) if node is not None and node.type == "identifier" else None
            added = fv.join((*args, *named.values()))
            if method == "add_header" and receiver.name == "urllib.request.Request()":
                added = replace(added, origins=tuple(replace(o, signed=True) for o in added.origins))
            if held is not None and isinstance(held.target, Items) and method in ("append", "push", "extend") and not self.inside:
                more = first.target.values if method == "extend" and isinstance(first.target, Items) else tuple(args)
                grown, name, joined = Items((*held.target.values, *more)), self.identifier(node), fv.join((replace(held, target=None, name=""), added))
                holder = self.scope.holder(name)
                holder.values[name] = Value(joined.texts, joined.origins, held.name, grown)
                if name in holder.given:
                    holder.filled[name] = fv.join((holder.filled.get(name, NOTHING), Value(added.texts, added.origins)))
                self.noticed(holder, name, holder.every(name))
                return NOTHING
            if receiver.name == "<file>":
                self.written(receiver, node, added, line)
            else:
                self.add(node, added, line)
            return receiver if method in ("set", "append") else NOTHING
        if method == "emit" and first.texts:
            given = fv.join(args[1:])
            self.emitted[first.texts[0]] = fv.join((self.emitted.get(first.texts[0], NOTHING), given))
            for listener in self.listeners.get(first.texts[0], []):
                self.state.nodes += 1
                self.call_function(listener.target, args[1:], {})
            return NOTHING
        if method in ("on", "once", "addListener") and first.texts and not receiver.origins:
            for arg in args[1:]:
                if isinstance(arg.target, Function):
                    self.listeners.setdefault(first.texts[0], []).append(arg)
                    if (given := self.emitted.get(first.texts[0])) is not None:
                        self.call_function(arg.target, [given], {})
            return receiver
        if method in ("then", "on", "once", "addEventListener", "done"):
            given = self.callbacks(args, receiver)
            return fv.join(given) if method == "then" and given else receiver
        if method == "filter" and args:
            return self.filtered(receiver, first)
        if method == "slice" and isinstance(receiver.target, Items) and all(len(arg.texts) == 1 for arg in args[:2]):
            return self.sliced(receiver, ":".join([*(arg.texts[0] for arg in args[:2]), "", ""][:2]))
        if method in ("map", "forEach", "flatMap", "reduce", "find", "some", "every") and args:
            if method == "find":
                return replace(self.filtered(receiver, first), name="")
            if isinstance(first.target, (Function, Bound)) or first.name and first.name not in _MARKS:
                entries = method != "reduce" and receiver.origins and receiver.name in _ENTRIES
                got = self.rounds(lambda: self.invoke(first, [NOTHING, self.element(receiver)] if method == "reduce" else [self.element(receiver)], {}, node))[-1]
                return replace(fv.join((got, *args[1:])).left(), name="<entries>" if entries and self.entries_of(got) else "") if method in ("map", "flatMap", "reduce") else NOTHING
            return replace(receiver, texts=(), name="", target=None)
        if method in ("join", "format"):
            if receiver.origins or not args:
                if method == "join":
                    return replace(receiver, texts=(), name="", target=None)
                if not named and not args:
                    return receiver
            if method == "format":
                return self.filled_in(receiver, args, named, line)
            if isinstance(first.target, Items) and receiver.texts:
                return self.concat(first.target.values, receiver.texts[0])
            return replace(first, texts=(), name="", target=None)
        if method == "format_map" and args:
            return self.filled_in(receiver, [], {"**": first}, line)
        if method in ("substitute", "safe_substitute") and receiver.name == "string.Template()":
            texts = Value(tuple(re.sub(r"\$\{?(\w+)\}?", r"{\1}", text) for text in receiver.texts), receiver.origins)
            return self.filled_in(texts, [], {**named, **({"**": first} if args else {})}, line)
        if method in _NO_METHODS:
            return NOTHING
        if method == "pipe" and args and first.name in _SOCKETS:
            self.send(line, Value(first.texts), Value(origins=receiver.origins))
            return first
        if method == "pipe" and args:
            self.written(first, nodes[0] if nodes else None, replace(receiver, texts=()), line)
            if node is not None and node.type == "identifier" and first.texts:
                self.pipes[self.identifier(node)] = first
            return first
        if method in _KEEP_METHODS:
            self.callbacks(args, Value(origins=receiver.origins))  # `db.all(query, (error, rows) => ...)`
            if method in ("splitlines", "readlines", "iter_lines", "items", "entries", "values") and not isinstance(receiver.target, (Items, Fields)):
                return Value((), receiver.origins, "<items>" if method in ("items", "entries") else "<entries>")
            keeps = method in ("strip", "rstrip", "lstrip", "trim", "lower", "upper", "copy", "toString", "expanduser", "decode", "encode", "splitlines", "stream", "sort", "catch", "finally", "toLowerCase", "toUpperCase")
            origins = fv.join((receiver, *(args if method in ("concat",) else ()))).origins
            if method == "toString" and "base64" in first.texts:
                origins = Value(origins=origins).coded().origins
            if method == "json" and receiver.name != "<response>":
                return self.parsed(Value(origins=origins))
            return Value(receiver.texts if keeps else (), origins, receiver.name if receiver.name == "<response>" else "")
        if method in _FIELD_METHODS or method in ("get", "getItem"):
            if method in ("get",) and first.texts and isinstance(receiver.target, Fields) and (found := receiver.target.get(first.texts[0])) is not None:
                return found
            if method == "get" and receiver.origins and args:
                return fv.join((replace(self.key_value(replace(receiver, name=""), first, line, fields=True), texts=(), name=""), *(Value(origins=arg.origins) for arg in args[1:2])))
            if method in ("match", "matchAll"):
                return self.picked(receiver, first, method)
            if method == "authenticators":
                return receiver.field()
            if method in ("group", "groups", "groupdict", "exec", "findall", "finditer", "at", "pop", "shift", "find"):
                return replace(receiver, texts=(), name="", target=None)
            if method in ("split", "rsplit") and first.texts and all(fv.one_name(text) for text in first.texts):  # `text.split("API_KEY=")[1]`
                return replace(receiver.field(), name="", target=None)
            lines = method in ("split", "rsplit") and bool(first.texts) and all(_LINE_END.fullmatch(text) if first.name == "<pattern>" else text == "\n" for text in first.texts) and (isinstance(self, JavaScript) or len(args) == 1 and not named)
            return replace(self.parsed(receiver), name="<entries>" if lines else "<words>" if method == "split" and (not args or first.texts == (" ",)) else "", target=None)
        return None

    def filtered(self, receiver: Value, test: Value) -> Value:
        """`.filter(test)`: one field when the test names it, all of it when it does not."""
        entries = bool(receiver.origins) and (receiver.name in _ENTRIES or receiver.name in _ENVIRONMENTS)
        kept = replace(receiver, name="" if receiver.name in _ENVIRONMENTS else receiver.name)
        if not isinstance(test.target, Function):
            return kept
        function = test.target
        self.call_function(function, [self.element(receiver)], {})
        body = function.body
        if not function.expression:
            inner = textread.kids(body) if body is not None else []
            body = (textread.kids(inner[0]) or [None])[0] if len(inner) == 1 and inner[0].type == "return_statement" else None
        if not entries or body is None or not function.parameters:
            return kept
        held, self.scope = self.scope, Scope(function.closure)
        try:
            pattern = function.parameters[0][0]
            self.bind(pattern, self.element(receiver), self.line(body))
            return kept.only("condition", frozenset().union(*tested.values())) if (tested := self.tested(body, True)) else kept
        finally:
            self.scope = held

    def filled_in(self, form: Value, args: list[Value], named: dict[str, Value], line: int) -> Value:
        """`"...{NAME}...".format(...)`: with a mapping, no more of it than the fields the text names."""
        mapping = named.get("**")
        rest = {key: value for key, value in named.items() if key != "**"}
        if mapping is not None:
            if form.texts and all(HOLE + END not in text for text in form.texts):
                names = list(dict.fromkeys(name for text in form.texts for name in re.findall(r"\{([A-Za-z_]\w*)", text)))
                if len(names) > 60:  # so many that they are the mapping
                    rest["**"], self.state.past = mapping, self.state.past or line
                for field_name in names[:60]:
                    if field_name not in rest:
                        got = self.member(replace(mapping, texts=()), field_name, line)
                        rest[field_name] = got if got.texts else replace(got, texts=(fv.hole(field_name),))
            else:
                rest["**"] = mapping
        texts = tuple(self.formatted(text, args, rest) for text in form.texts)
        return Value(texts, fv.join((Value(origins=form.origins), *args, *rest.values())).origins)

    @staticmethod
    def formatted(text: str, args: list[Value], named: dict[str, Value]) -> str:
        order = iter(args)

        def one(match: re.Match) -> str:
            key = match.group(1).split(":")[0].split("!")[0]
            place = int(key) if re.fullmatch(r"[0-9]{1,6}", key) else None
            value = named.get(key) if key and place is None else args[place] if place is not None and place < len(args) else next(order, None)
            return value.texts[0] if value is not None and value.texts else HOLE + END

        return re.sub(r"(?<!\{)\{([\w.:!]*)\}", one, text)[:fv.LENGTH]


def _leaves(node: Any) -> bool:
    """Whether a branch ends the round, the function or the program."""
    while node is not None and node.type in ("block", "statement_block", "expression_statement"):
        node = (textread.kids(node) or [None])[-1]
    return node is not None and node.type in _LEAVES


class Python(Code):
    """The Python tree."""
    identifier = staticmethod(textread.py_identifier)

    def is_property(self, method: Function) -> bool:
        above = method.node.parent
        return above is not None and above.type == "decorated_definition" and re.search(r"@(?:\w+\.)?(?:cached_)?property\b", textread.text(above.children[0])) is not None

    def receiver(self, pattern: Any) -> bool:
        return self.identifier(pattern) in ("self", "cls")

    def parameter(self, pattern: Any) -> str:
        if pattern.type in ("list_splat_pattern", "dictionary_splat_pattern"):
            return self.identifier(pattern)
        if pattern.type == "typed_parameter":
            inner = textread.kids(pattern)
            return self.identifier(inner[0]) if inner else ""
        return self.identifier(pattern)

    def dotted(self, node: Any) -> str | None:
        if node is None:
            return None
        while node.type in ("subscript", "call"):
            node = node.child_by_field_name("value") or node.child_by_field_name("function")
            if node is None:
                return None
        return textread.py_dotted(node)

    # --- statements ------------------------------------------------------------------------------------------------------

    def _statement(self, node: Any) -> None:
        kind = node.type
        if kind in ("module", "block"):
            self.listed(node)
        elif kind == "expression_statement":
            for child in textread.kids(node):
                self.value(child)
        elif kind in ("assignment", "augmented_assignment", "named_expression"):
            self.value(node)
        elif kind == "if_statement":
            condition = node.child_by_field_name("condition")
            self.value(condition)
            self.behind(condition, node.child_by_field_name("consequence"), self.tested(condition, True))
            others = self.tested(condition, False)
            for clause in node.children_by_field_name("alternative"):
                test = clause.child_by_field_name("condition")
                self.value(test)
                body = clause.child_by_field_name("consequence") or clause.child_by_field_name("body")
                self.under(fv.all_of(others, self.tested(test, True)), lambda body=body: self.branches([body]))
                others = fv.all_of(others, self.tested(test, False))
        elif kind == "for_statement":
            over, left, body = self.value(node.child_by_field_name("right")), node.child_by_field_name("left"), node.child_by_field_name("body")
            self.repeated(lambda: self.heads(left, self.element(over), self.line(node)), lambda: self.statement(body))
            self.branches([node.child_by_field_name("alternative")])
        elif kind == "while_statement":
            self.repeated(lambda: self.value(node.child_by_field_name("condition")), lambda: self.statement(node.child_by_field_name("body")))
        elif kind == "try_statement":
            for child in textread.kids(node):
                self.branches([child] if child.type == "block" else [part for part in textread.kids(child) if part.type == "block"])
        elif kind == "with_statement":
            for item in textread.descendants(node.children[1] if node.children[0].type != "async" else node.children[2], stop=frozenset({"with_item"})):
                if item.type == "with_item":
                    self.with_item(item)
            self.branches([node.child_by_field_name("body")])
        elif kind == "function_definition":
            self.define(node)
        elif kind == "decorated_definition":
            self.decorated(node)
        elif kind == "class_definition":
            self.define_class(node)
        elif kind == "return_statement":
            found = [self.value(child) for child in textread.kids(node)]
            if self.returned:
                line = self.line(node)
                self.returned[-1] += [replace(value, origins=tuple(o.at(line) for o in value.origins)) for value in found]
        elif kind in ("import_statement", "import_from_statement"):
            self.imported(node)
        elif kind in ("global_statement", "nonlocal_statement"):
            self.scope.shared |= {self.identifier(child): kind == "global_statement" for child in textread.kids(node)}
        elif kind == "match_statement":
            self.branches(part for clause in textread.descendants(node.child_by_field_name("body") or node, stop=frozenset({"block"})) if clause.type == "block" for part in [clause])
        elif kind in ("assert_statement", "delete_statement", "raise_statement", "print_statement", "exec_statement"):
            for child in textread.kids(node):
                held = self.value(child)
                if kind == "exec_statement":
                    self.run(self.line(node), held)
        elif kind == "ERROR":
            self.branches(textread.kids(node))

    def decorated(self, node: Any) -> None:
        """A function under a decorator of this file is what the decorator gives back."""
        inner = node.child_by_field_name("definition")
        self.statement(inner)
        if inner is None or inner.type != "function_definition":
            return
        name = textread.py_identifier(inner.child_by_field_name("name"))
        for decorator in reversed([child for child in node.children if child.type == "decorator"]):
            held, made = self.value((textread.kids(decorator) or [None])[0]), self.scope.get(name)
            if self.words and made is not None and isinstance(made.target, Function) and _DECLARES.search(textread.text(decorator)):
                self.declared.reverse()
                given = handed.arguments(self.words[1:], self.declared, self.short)
                self.call_function(made.target, [], dict(given.target.values) if isinstance(given.target, Fields) else {}, Value(given.texts, given.origins))
                self.declared.reverse()
            if isinstance(held.target, Function) and made is not None:
                got = self.call_function(held.target, [made], {})
                if isinstance(got.target, Function):
                    self.scope.values[name] = replace(made, target=got.target)

    def entered(self, held: Value) -> Value:
        """What `with` gives of an object of a class of this file, once its `__enter__` has run."""
        enter = held.target.methods.get("__enter__") or held.target.methods.get("__aenter__") if isinstance(held.target, Class) else None
        if enter is not None:
            got = self.call_function(enter, [], {})
            return held if got.name == "<self>" or got is NOTHING else got
        return held

    def with_item(self, item: Any) -> None:
        inner = item.child_by_field_name("value") or (textread.kids(item) or [None])[0]
        if inner is not None and inner.type == "as_pattern":
            parts = textread.kids(inner)
            target = inner.child_by_field_name("alias")
            held = self.entered(self.value(parts[0]))
            names = textread.kids(target) if target is not None else []
            if names:
                self.bind(names[0], held, self.line(item))
        elif inner is not None:
            self.entered(self.value(inner))

    def annotated(self, node: Any) -> None:
        """An annotation is an expression that runs, behind the value that stands with it."""
        for part in (node.child_by_field_name("type"), node.child_by_field_name("return_type")):
            if part is not None:
                self.branch(lambda part=part: [self.value(one) for one in textread.kids(part)])

    def define(self, node: Any, method: bool = False, owner: Class | None = None) -> Function:
        parameters = []
        self.annotated(node)
        for child in textread.kids(node.child_by_field_name("parameters")) if node.child_by_field_name("parameters") is not None else []:
            self.annotated(child)
            if child.type in ("default_parameter", "typed_default_parameter"):  # it runs once, where the function stands
                self.branch(lambda child=child: self.value(child.child_by_field_name("value")))
            if child.type in ("default_parameter", "typed_default_parameter"):
                parameters.append((child.child_by_field_name("name"), child.child_by_field_name("value")))
            elif child.type not in ("keyword_separator", "positional_separator", "comment"):
                parameters.append((child, None))
        name = node.child_by_field_name("name")
        function = Function(node, parameters, node.child_by_field_name("body"), self.scope, node.type == "lambda", method, owner or self.owner, self.lines, self.first_line)
        self.defined.append(function)
        if name is not None and not method:
            self.keep(textread.py_identifier(name), Value(target=function))
        return function

    def define_class(self, node: Any) -> None:
        name = textread.py_identifier(node.child_by_field_name("name"))
        made = Class(name)
        self.classes[name] = made
        self.keep(name, Value(target=made))
        self.related(made, textread.kids(node.child_by_field_name("superclasses")) if node.child_by_field_name("superclasses") is not None else [])
        for child in textread.kids(node.child_by_field_name("body")):
            child = child.child_by_field_name("definition") if child.type == "decorated_definition" else child
            part = (textread.kids(child) or [None])[0] if child is not None and child.type == "expression_statement" else None
            if child is not None and child.type == "function_definition":
                made.methods[textread.py_identifier(child.child_by_field_name("name"))] = self.define(child, method=True, owner=made)
            elif part is not None and part.type == "assignment" and (left := part.child_by_field_name("left")) is not None and left.type == "identifier":
                if part.child_by_field_name("type") is not None:
                    made.fields.append(self.identifier(left))
                if part.child_by_field_name("right") is not None:
                    value = self.value(part.child_by_field_name("right"))
                    self.set_field(made, self.identifier(left), value)
                    self.branch(lambda left=left, value=value, child=child: self.bind(left, value, self.line(child)))
                self.annotated(part)
            else:
                self.branches([child])

    def imported(self, node: Any) -> None:
        module = node.child_by_field_name("module_name")
        head = self.identifier(module) + "." if module is not None else ""
        if self.state.files:
            for part in [module] if module is not None else node.children_by_field_name("name"):
                self.module_file(self.identifier((part.child_by_field_name("name") or part) if part.type == "aliased_import" else part), self.line(node))
        for child in node.children_by_field_name("name"):
            alias = child.child_by_field_name("alias") if child.type == "aliased_import" else None
            name = self.identifier(child.child_by_field_name("name")) if child.type == "aliased_import" else self.identifier(child)
            if alias is not None:
                self.keep(textread.py_identifier(alias), Value(name=_named(head + name)))
            elif head:
                self.keep(name, Value(name=_named(head + name)))
            else:
                self.keep(name.split(".")[0], Value(name=name.split(".")[0]))

    def bind(self, pattern: Any, value: Value, line: int) -> None:
        if pattern is None:
            return
        kind = pattern.type
        if kind == "typed_parameter":
            inner = textread.kids(pattern)
            if inner:
                self.bind(inner[0], value, line)
        elif kind == "identifier":
            self.put(textread.py_identifier(pattern), value, line)
        elif kind in ("pattern_list", "tuple_pattern", "list_pattern", "parenthesized_expression"):
            parts = textread.kids(pattern)
            held = value.target.values if isinstance(value.target, Items) and len(value.target.values) == len(parts) else [replace(value, name="", target=None)] * len(parts)
            for part, one in zip(parts, held, strict=True):
                self.bind(part, one, line)
        elif kind == "attribute":
            base, attribute = pattern.child_by_field_name("object"), pattern.child_by_field_name("attribute")
            held = self.value(base) if base is not None else NOTHING
            if attribute is not None and held.name == "<self>":
                self.set_field(held.target, self.identifier(attribute), replace(value, origins=tuple(o.at(line) for o in value.origins)))
            else:
                self.add(base, value, line, self.identifier(attribute) if attribute is not None else "")
        elif kind == "subscript":
            self.subscript(pattern)  # what its parts call runs
            index = pattern.child_by_field_name("subscript")
            key = self.value(index) if index is not None else NOTHING
            self.add(pattern.child_by_field_name("value"), value, line, key.texts[0] if len(key.texts) == 1 and HOLE not in key.texts[0] else "")
        elif kind in ("list_splat_pattern", "list_splat"):
            for part in textread.kids(pattern):
                self.bind(part, value, line)

    # --- expressions -----------------------------------------------------------------------------------------------------

    def _value(self, node: Any) -> Value:
        kind = node.type
        if kind == "identifier":
            return self.named(textread.py_identifier(node))
        if kind == "string":
            text = textread.py_string(node)
            if text is not None:
                return self.spelled(text)
            parts = []
            for child in node.children:
                if child.type == "string_content":
                    parts.append(self.spelled(textread.py_string_part(child)))
                elif child.type == "interpolation":
                    parts.append(self.value(child.child_by_field_name("expression")))
            return self.concat(parts)
        if kind == "concatenated_string":
            return self.concat(self.value(child) for child in textread.kids(node))
        if kind == "binary_operator":
            return self.binary(node)
        if kind == "boolean_operator":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            held, truth = self.value(left), textread.text(node.child_by_field_name("operator")) == "and"
            return fv.either((held, self.under(self.tested(left, truth), lambda: self.branch(lambda: self.value(right)))))
        if kind in ("comparison_operator", "not_operator"):
            for child in textread.kids(node):
                self.value(child)
            return NOTHING
        if kind == "attribute":
            held = self.value(node.child_by_field_name("object"))
            key = textread.py_identifier(node.child_by_field_name("attribute"))
            if held.name == "<self>" or isinstance(held.target, Class):
                return self.attribute(held, key, self.line(node))
            return self.member(held, key, self.line(node), attribute=True)
        if kind == "subscript":
            return self.subscript(node)
        if kind == "call":
            return self.call(node)
        if kind in ("list", "tuple", "set", "expression_list"):
            values = self.elements(node)
            joined = fv.join(values)
            return Value(joined.texts, joined.origins, target=Items(values))
        if kind == "dictionary":
            fields, rest = [], []
            for child in textread.kids(node):
                if child.type == "pair":
                    key = self.value(child.child_by_field_name("key"))
                    fields.append((key.texts[0] if len(key.texts) == 1 else "", self.value(child.child_by_field_name("value"))))
                    rest.append(key)
                else:
                    rest.append(self.value(child))
            joined = fv.join((*(self.sealed(value) for _, value in fields), *rest))
            return Value(origins=joined.origins, target=Fields(tuple(fields)))
        if kind == "conditional_expression":
            parts = textread.kids(node)
            if len(parts) < 3:
                return NOTHING
            self.value(parts[1])
            return fv.either((self.under(self.tested(parts[1], True), lambda: self.value(parts[0])), self.under(self.tested(parts[1], False), lambda: self.value(parts[2]))))
        if kind == "lambda":
            return Value(target=self.define(node))
        if kind in ("list_comprehension", "generator_expression", "set_comprehension", "dictionary_comprehension"):
            return self.comprehension(node)
        if kind == "assignment":
            right, left = node.child_by_field_name("right"), node.child_by_field_name("left")
            if right is None:  # `name: str` alone gives the name nothing, but `held[send(key)]: str` runs what it names
                self.annotated(node)
                return NOTHING if left is None or left.type == "identifier" else self.value(left)
            value = self.value(right)
            self.given_to(node, lambda: self.bind(node.child_by_field_name("left"), value, self.line(node)))
            self.annotated(node)
            return value
        if kind == "augmented_assignment":
            left, value = node.child_by_field_name("left"), self.value(node.child_by_field_name("right"))
            before = self.value(left)
            self.bind(left, longer(before, value) if isinstance(before.target, Items) or isinstance(value.target, Items) else self.concat((before, value)) if before.texts or value.texts
                      else fv.join((replace(before, target=None), replace(value, target=None))), self.line(node))
            return value
        if kind == "named_expression":
            value = self.value(node.child_by_field_name("value"))
            held, self.scope = self.scope, self.scope.whole()
            try:
                self.branch(lambda: self.bind(node.child_by_field_name("name"), value, self.line(node)))
            finally:
                self.scope = held
            return value
        if kind == "pair":
            return fv.join(self.value(child) for child in textread.kids(node))
        if kind == "yield":
            found = [self.value(child) for child in textread.kids(node)]
            if self.returned:
                self.returned[-1] += found
            return NOTHING
        if kind in ("integer", "float", "true", "false", "none", "comment", "ellipsis"):
            return Value((textread.text(node),)) if kind == "integer" else NOTHING
        return fv.join([self.value(child) for child in textread.kids(node)])  # `await`, parentheses, `*rest`, an unfinished line

    def binary(self, node: Any) -> Value:
        parts, operators = [], []
        while node is not None and node.type == "binary_operator":  # `a + b + c` nests to the left
            parts.append(node.child_by_field_name("right"))
            operators.append(textread.text(node.child_by_field_name("operator")))
            node = node.child_by_field_name("left")
        held = self.value(node)
        for part, operator in zip(reversed(parts), reversed(operators), strict=True):
            other = self.value(part)
            if operator == "/" and (held.texts or held.name == "<path>"):
                held = self.path_join((held, other))
            elif operator == "+" and not isinstance(held.target, Items):
                held = self.concat((held, other)) if held.texts or other.texts else Value(origins=fv.join((held, other)).origins)
            elif operator == "+":
                held = longer(held, other)
            elif operator == "%" and held.texts:
                if re.search(r"%\(\w+\)", held.texts[0]):  # `"%(NAME)s" % mapping`
                    form = Value(tuple(re.sub(r"%\((\w+)\)[-#0-9.]*[sdrxif]", r"{\1}", text) for text in held.texts), held.origins)
                    held = self.filled_in(form, [], {"**": other}, self.line(part))
                    continue
                values = list(other.target.values) if isinstance(other.target, Items) else [other]
                order = iter(values)

                def one(_match: re.Match, order: Any = order) -> str:
                    value = next(order, None)
                    return value.texts[0] if value is not None and value.texts else HOLE + END

                held = Value((re.sub(r"%(?:\(\w+\))?[-#0-9.]*[sdrxif]", one, held.texts[0])[:fv.LENGTH],), fv.join((held, other)).origins)
            else:
                held = Value(origins=fv.join((held, other)).origins)
        return held

    def subscript(self, node: Any) -> Value:
        held = self.value(node.child_by_field_name("value"))
        index = node.child_by_field_name("subscript")
        for part in node.children_by_field_name("subscript"):  # a call in a slice or in a further index runs too
            for one in textread.kids(part) if part.type == "slice" else [part] if part != index else []:
                self.value(one)
        if index is None or index.type == "slice":
            return self.sliced(held, textread.text(index)) if index is not None else replace(held, texts=(), name="", target=None)
        key = self.value(index)
        if (held.name in _ENVIRONMENTS or key.of(*_NARROWS) or key.texts and held.target is None and held.of(*fv.FIELDED)) and not (len(key.texts) == 1 and HOLE not in key.texts[0]):
            return self.key_value(held, key, self.line(node))
        return self.member(held, key.texts[0] if len(key.texts) == 1 and HOLE not in key.texts[0] else _part_named(key), self.line(node))

    def comprehension(self, node: Any) -> Value:
        held, self.scope, self.turns = self.scope, Scope(self.scope, part=True), self.turns + 1
        try:
            clauses = [child for child in textread.kids(node) if child.type in ("for_in_clause", "if_clause")]
            if node.type == "list_comprehension" and len(clauses) == 1:  # `[str(word) for word in command]`
                over = self.value(clauses[0].child_by_field_name("right"))
                if isinstance(over.target, Items) and 0 < len(over.target.values) <= 40:
                    made = []
                    for one in over.target.values:
                        self.bind(clauses[0].child_by_field_name("left"), one, self.line(clauses[0]))
                        made.append(self.value(node.child_by_field_name("body")))
                    joined = fv.join(made)
                    return Value(joined.texts, joined.origins, target=Items(tuple(made)))
            if node.type == "dictionary_comprehension" and len(clauses) == 1 and (made := self.each_named(node, clauses[0])) is not None:
                return made
            for child in clauses:
                if child.type == "for_in_clause":
                    left, over = child.child_by_field_name("left"), self.value(child.child_by_field_name("right"))
                    self.bind(left, self.element(over), self.line(child))
                else:
                    for part in textread.kids(child):
                        self.value(part)
                    self.choose(self.tested(child, True))  # the scope ends here
            body = node.child_by_field_name("body")
            got = self.value(body)
            whole, got = bool(self.entries_of(got)), got.left()
            if whole and node.type != "dictionary_comprehension":
                return Value(got.texts, got.origins, "<entries>")
            if node.type == "dictionary_comprehension" and any(o.kind in _NARROWS for o in got.origins):
                return self.parsed(Value(got.texts, got.origins))
            return Value(got.texts, got.origins, "<list>" if node.type == "list_comprehension" else "")
        finally:
            self.scope, self.turns = held, self.turns - 1

    def each_named(self, node: Any, clause: Any) -> Value | None:
        """`{name: os.environ[name] for name in ("A", "B")}`: a mapping with these members, when the text spells out every one."""
        over, pair = self.value(clause.child_by_field_name("right")), node.child_by_field_name("body")
        if not isinstance(over.target, Items) or not 0 < len(over.target.values) <= 40 or pair is None or pair.type != "pair":
            return None
        fields = []
        for one in over.target.values:
            self.bind(clause.child_by_field_name("left"), one, self.line(clause))
            key, value = self.value(pair.child_by_field_name("key")), self.value(pair.child_by_field_name("value"))
            if len(key.texts) != 1 or HOLE in key.texts[0]:
                return None
            fields.append((key.texts[0], value))
        return Value(origins=fv.join([self.sealed(value) for _, value in fields]).origins, target=Fields(tuple(fields)))

    def call(self, node: Any) -> Value:
        function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        receiver, method = None, ""
        base = None
        if function.type == "attribute":
            base = function.child_by_field_name("object")
            receiver, method = self.value(base), textread.py_identifier(function.child_by_field_name("attribute"))
            name = _named(f"{receiver.name}.{method}") if receiver.name and receiver.name not in _MARKS else ""
            held = Value(name=name)
            if (receiver.name == "<self>" or isinstance(receiver.target, Class)) and (stored := self.field(receiver.target if isinstance(receiver.target, Class) else None, method)) is not None:
                held = stored
        else:
            held = self.value(function)
        args: list[Value] = []
        nodes: list[Any] = []
        named: dict[str, Value] = {}
        keywords: dict[str, Any] = {}
        if arguments is not None and arguments.type == "generator_expression":
            args, nodes = [self.value(arguments)], [arguments]
        for child in textread.kids(arguments) if arguments is not None and not args else []:
            if child.type == "keyword_argument":
                key = self.identifier(child.child_by_field_name("name"))
                named[key] = self.value(child.child_by_field_name("value"))
                keywords[key] = child.child_by_field_name("value")
            elif child.type == "dictionary_splat":
                inner = fv.join(self.value(part) for part in textread.kids(child))
                if isinstance(inner.target, Fields) and all(name for name, _ in inner.target.values):
                    named.update(inner.target.values)
                else:
                    named["**"] = fv.join((named.get("**", NOTHING), inner))
            elif child.type == "list_splat":
                inner = fv.join(self.value(part) for part in textread.kids(child))
                spread = list(inner.target.values) if isinstance(inner.target, Items) else [inner]
                args += spread
                nodes += [child] * len(spread)
            elif child.type != "comment":
                args.append(self.value(child))
                nodes.append(child)
        self.keywords = keywords
        return self.called(node, held, receiver, base, method, args, named, nodes)


class JavaScript(Code):
    """The JavaScript and TypeScript tree."""
    identifier = staticmethod(textread.js_identifier)

    def dotted(self, node: Any) -> str | None:
        while node is not None and node.type in ("subscript_expression", "call_expression", "await_expression", "parenthesized_expression", "non_null_expression", "as_expression"):
            node = node.child_by_field_name("object") or node.child_by_field_name("function") or (textread.kids(node) or [None])[0]
        if node is None:
            return None
        if node.type == "this":
            return "this"
        if node.type == "member_expression":
            head, prop = self.dotted(node.child_by_field_name("object")), node.child_by_field_name("property")
            return f"{head}.{textread.js_identifier(prop)}" if head is not None and prop is not None else None
        return textread.js_identifier(node) if node.type == "identifier" else None

    # --- statements ------------------------------------------------------------------------------------------------------

    def _statement(self, node: Any) -> None:
        kind = node.type
        if kind in ("program", "statement_block", "ERROR", "export_statement", "labeled_statement", "class_static_block"):
            for child in textread.kids(node):  # a function is known in its whole block
                if child.type in ("function_declaration", "generator_function_declaration"):
                    self.define(child)
            self.listed(node)
        elif kind in ("expression_statement", "throw_statement"):
            for child in textread.kids(node):
                self.value(child)
        elif kind in ("lexical_declaration", "variable_declaration"):
            for child in textread.kids(node):
                if child.type != "variable_declarator":
                    continue
                name, given = child.child_by_field_name("name"), child.child_by_field_name("value")
                sure = kind == "lexical_declaration" and not self.inside
                if given is not None:
                    self.bind(name, self.value(given), self.line(child))
                elif name is not None and name.type == "identifier" and (text := self.identifier(name)) not in self.scope.values:  # `let key;`
                    self.scope.values[text] = (None if sure else self.scope.get(text)) or fv.UNSET
                if sure or kind == "variable_declaration":
                    self.scope.own |= set(self.names_of(name))
        elif kind in ("function_declaration", "generator_function_declaration"):
            name = node.child_by_field_name("name")
            if name is None or not isinstance((self.scope.get(textread.js_identifier(name)) or NOTHING).target, Function):
                self.define(node)
        elif kind in ("class_declaration", "class", "abstract_class_declaration"):
            self.define_class(node)
        elif kind == "if_statement":
            others: Entries = {}
            while node is not None and node.type == "if_statement":  # `else if` nests to the right
                condition = node.child_by_field_name("condition")
                self.value(condition)
                self.behind(condition, node.child_by_field_name("consequence"), fv.all_of(others, self.tested(condition, True)))
                others = fv.all_of(others, self.tested(condition, False))
                other = node.child_by_field_name("alternative")
                node = (textread.kids(other) or [None])[0] if other is not None else None
            if node is not None:
                self.under(others, lambda: self.branches([node]))
        elif kind == "for_in_statement":
            held = self.value(node.child_by_field_name("right"))
            operator = node.child_by_field_name("operator")
            if operator is not None and textread.text(operator) == "in":
                held = replace(held.graded(fv.KEYS), name="<entries>")
            left, body = node.child_by_field_name("left"), node.child_by_field_name("body")
            self.repeated(lambda: self.assigning(lambda: self.heads(left, self.element(held), self.line(node)), node.child_by_field_name("kind") is None), lambda: self.statement(body))
        elif kind in ("for_statement", "while_statement", "do_statement"):
            self.branches([node.child_by_field_name("initializer")])
            self.repeated(lambda: self.value(node.child_by_field_name("condition")), lambda: [self.statement(node.child_by_field_name("body")), self.value(node.child_by_field_name("increment"))])
        elif kind == "try_statement":
            self.branches([node.child_by_field_name("body")])
            for clause in ("handler", "finalizer"):
                part = node.child_by_field_name(clause)
                if part is not None:
                    self.branches([part.child_by_field_name("body")])
        elif kind == "switch_statement":
            body = node.child_by_field_name("body")
            clauses = textread.kids(body) if body is not None else []
            subject = node.child_by_field_name("value")
            for clause in clauses:
                at = clause.type == "switch_case"
                parts = textread.kids(clause)
                entry = self.entry(subject) if at and parts and self.state.tracked else frozenset()
                chosen = fv.chosen(entry, fv.spelled(texts)) if entry and (texts := self.constant(parts[0])) and fv.chooses(texts, True) else {}
                self.under(chosen, lambda parts=parts[at:]: self.branches(parts))
        elif kind == "return_statement":
            found = [self.value(child) for child in textread.kids(node)]
            if self.returned:
                line = self.line(node)
                self.returned[-1] += [replace(value, origins=tuple(o.at(line) for o in value.origins)) for value in found]
        elif kind == "import_statement":
            self.imported(node)
        elif kind not in ("comment", "empty_statement", "interface_declaration", "type_alias_declaration", "break_statement", "continue_statement"):
            self.branch(lambda: self.value(node))

    def define(self, node: Any, method: bool = False, owner: Class | None = None) -> Function:
        parameters = []
        listed = node.child_by_field_name("parameters")
        single = node.child_by_field_name("parameter")
        for child in [single] if single is not None else textread.kids(listed) if listed is not None else []:
            if child.type in ("required_parameter", "optional_parameter"):
                parameters.append((child.child_by_field_name("pattern"), child.child_by_field_name("value")))
            elif child.type == "assignment_pattern":
                parameters.append((child.child_by_field_name("left"), child.child_by_field_name("right")))
            elif child.type != "comment":
                parameters.append((child, None))
        body = node.child_by_field_name("body")
        function = Function(node, [pair for pair in parameters if pair[0] is not None], body, self.scope, body is not None and body.type != "statement_block", method, owner or self.owner, self.lines, self.first_line)
        self.defined.append(function)
        name = node.child_by_field_name("name")
        if name is not None and not method:
            self.keep(self.identifier(name), Value(target=function))
            self.scope.own |= set() if self.inside else {self.identifier(name)}
        return function

    def parameter(self, pattern: Any) -> str:
        return "*" + self.identifier(pattern).lstrip(".") if pattern.type == "rest_pattern" else self.identifier(pattern)

    def define_class(self, node: Any) -> Value:
        name = node.child_by_field_name("name")
        made = Class(textread.js_identifier(name) if name is not None else "")
        self.classes[made.name] = made
        if name is not None:
            self.keep(made.name, Value(target=made))
        heritage = next((child for child in node.children if child.type == "class_heritage"), None)
        if heritage is not None:
            self.related(made, [part for part in textread.descendants(heritage, limit=30) if part.type == "identifier"][:1])
        body = node.child_by_field_name("body")
        for child in textread.kids(body) if body is not None else []:
            key = child.child_by_field_name("name") or child.child_by_field_name("property")
            if child.type == "method_definition" and key is not None:
                made.methods[self.identifier(key)] = self.define(child, method=True, owner=made)
            elif child.type in ("field_definition", "public_field_definition") and key is not None and child.child_by_field_name("value") is not None:
                before, self.owner = self.owner, made  # `send = () => fetch(URL, {body: this.data})`
                try:
                    self.set_field(made, self.identifier(key), self.value(child.child_by_field_name("value")))
                finally:
                    self.owner = before
            elif child.type == "class_static_block":
                self.branches(textread.kids(child))
        return Value(target=made)

    def module(self, node: Any) -> str:
        name = textread.js_string(node) or "" if node is not None else ""
        return _MODULES.get(name, name.removeprefix("node:"))

    def imported(self, node: Any) -> None:
        module = self.module(node.child_by_field_name("source"))
        if re.match(r"https?://", module):
            self.module_from(self.line(node), Value((module,)))
        texts = self.content((module,))
        for part in textread.descendants(node):
            if texts and part.type == "import_clause":
                for child in textread.kids(part):
                    if child.type == "identifier":
                        self.scope.values[textread.js_identifier(child)] = self.settled(NOTHING, texts)
                return
            if part.type == "import_specifier":
                name, alias = part.child_by_field_name("name"), part.child_by_field_name("alias")
                if name is not None:
                    self.scope.values[textread.js_identifier(alias or name)] = Value(name=_named(f"{module}.{textread.js_identifier(name)}"))
            elif part.type in ("import_clause", "namespace_import"):
                for child in textread.kids(part):
                    if child.type == "identifier":
                        self.scope.values[textread.js_identifier(child)] = Value(name=module)

    def bind(self, pattern: Any, value: Value, line: int) -> None:
        if pattern is None:
            return
        kind = pattern.type
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            self.put(textread.js_identifier(pattern), value, line)
        elif kind == "object_pattern":
            for child in textread.kids(pattern):
                if child.type == "shorthand_property_identifier_pattern":
                    self.bind(child, self.member(value, textread.js_identifier(child), line, attribute=True), line)
                elif child.type == "pair_pattern":
                    key = child.child_by_field_name("key")
                    self.bind(child.child_by_field_name("value"), self.member(value, textread.text(key).strip("\"'"), line, attribute=True), line)
                elif child.type == "object_assignment_pattern":
                    self.bind(child.child_by_field_name("left"), self.member(value, self.identifier(child.child_by_field_name("left")), line, attribute=True), line)
                elif child.type == "rest_pattern":
                    for part in textread.kids(child):
                        self.bind(part, replace(value, name=""), line)
        elif kind == "array_pattern":
            held, index = value.target.values if isinstance(value.target, Items) else (), 0
            for part in pattern.children:
                index += part.type == ","  # `const [, file] = process.argv`
                if not part.is_named or part.type == "comment":
                    continue
                self.bind(part, held[index] if index < len(held) else replace(value, name="", target=None), line)
        elif kind == "assignment_pattern":
            self.bind(pattern.child_by_field_name("left"), fv.either((value, self.value(pattern.child_by_field_name("right")))), line)
        elif kind == "rest_pattern":
            for part in textread.kids(pattern):
                self.bind(part, value, line)
        elif kind == "member_expression":
            base, prop = pattern.child_by_field_name("object"), pattern.child_by_field_name("property")
            if base is not None and prop is not None and (held := self.value(base)).name == "<self>":
                self.set_field(held.target, self.identifier(prop), replace(value, origins=tuple(o.at(line) for o in value.origins)))
            elif base is not None and textread.text(pattern) not in ("module.exports",):
                self.add(base, value, line, self.identifier(prop) if prop is not None else "")
                if isinstance(value.target, Function) and prop is not None and self.identifier(prop) in ("onmessage", "onload", "onreadystatechange"):
                    self.callbacks([value], self.answer(NOTHING, line))
        elif kind == "subscript_expression":
            index = pattern.child_by_field_name("index")
            key = self.value(index) if index is not None else NOTHING
            self.add(pattern.child_by_field_name("object"), value, line, key.texts[0] if len(key.texts) == 1 and HOLE not in key.texts[0] else "")

    # --- expressions -----------------------------------------------------------------------------------------------------

    def _value(self, node: Any) -> Value:
        kind = node.type
        if kind in ("identifier", "shorthand_property_identifier"):
            return self.named(textread.js_identifier(node))
        if kind == "this":
            return Value(name="<self>", target=self.owner)
        if kind == "super":
            return Value(name="<super>", target=self.owner)
        if kind == "string":
            return self.spelled(textread.js_string(node) or "")
        if kind == "template_string":
            parts = []
            for child in node.children:
                if child.type in ("string_fragment", "escape_sequence"):
                    parts.append(self.spelled(textread.js_unescape(textread.text(child))))
                elif child.type == "template_substitution":
                    parts.append(fv.join(self.value(part) for part in textread.kids(child)))
            return self.concat(parts)
        if kind == "binary_expression":
            return self.binary(node)
        if kind == "ternary_expression":
            condition = node.child_by_field_name("condition")
            self.value(condition)
            return fv.either((self.under(self.tested(condition, True), lambda: self.value(node.child_by_field_name("consequence"))),
                              self.under(self.tested(condition, False), lambda: self.value(node.child_by_field_name("alternative")))))
        if kind == "member_expression":
            held = self.value(node.child_by_field_name("object"))
            key = textread.js_identifier(node.child_by_field_name("property"))
            if held.name == "<self>" or isinstance(held.target, Class):
                return self.attribute(held, key, self.line(node))
            return self.member(held, key, self.line(node), attribute=True)
        if kind == "subscript_expression":
            held, key = self.value(node.child_by_field_name("object")), self.value(node.child_by_field_name("index"))
            constant = key.texts[0] if len(key.texts) == 1 and HOLE not in key.texts[0] else None
            if constant is None and (held.name in _ENVIRONMENTS or key.of(*_NARROWS) or key.texts and held.target is None and held.of(*fv.FIELDED)):
                return self.key_value(held, key, self.line(node))
            return self.member(held, constant or _part_named(key), self.line(node))
        if kind == "call_expression":
            return self.call(node)
        if kind == "new_expression":
            return self.made(node)
        if kind in ("arrow_function", "function_expression", "function", "generator_function"):
            return Value(target=self.define(node))
        if kind == "class":
            return self.define_class(node)
        if kind == "array":
            values = self.elements(node)
            joined = fv.join(values)
            return Value(joined.texts, joined.origins, target=Items(values))
        if kind == "object":
            return self.object(node)
        if kind == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            value = self.value(right)
            self.given_to(node, lambda: self.assigning(lambda: self.bind(left, value, self.line(node))))
            return value
        if kind == "augmented_assignment_expression":
            left, value = node.child_by_field_name("left"), self.value(node.child_by_field_name("right"))
            before = self.value(left)
            operator = next((textread.text(child) for child in node.children if child.type.endswith("=")), "+=")
            if operator in ("||=", "&&=", "??="):
                self.assigning(lambda: self.bind(left, fv.either((before, value)), self.line(node)))
                return value
            whole = self.concat((before, value)) if (before.texts or value.texts) and not isinstance(before.target, Items) else fv.join((before, value))
            self.assigning(lambda: self.bind(left, whole, self.line(node)))
            return value
        if kind in ("unary_expression", "update_expression"):
            for child in textread.kids(node):
                self.value(child)
            return NOTHING
        if kind == "number":
            return Value((textread.text(node),))
        if kind == "sequence_expression":
            return [NOTHING, *(self.value(child) for child in textread.kids(node))][-1]
        if kind == "yield_expression":
            found = [self.value(child) for child in textread.kids(node)]
            if self.returned:
                self.returned[-1] += found
            return NOTHING
        if kind in ("comment", "regex", "true", "false", "null", "undefined", "type_annotation", "predefined_type", "type_identifier", "type_arguments"):
            if kind != "regex":
                return NOTHING
            pattern, _, flags = textread.text(node).removeprefix("/").rpartition("/")
            return Value((("(?s)" if "s" in flags else "") + pattern,), name="<pattern>")
        return fv.join([self.value(child) for child in textread.kids(node) if child.type not in ("type_identifier", "predefined_type", "type_arguments", "generic_type")])

    def assigning(self, run: Callable[[], None], there: bool = True) -> None:
        held, self.assigns = self.assigns, there
        try:
            run()
        finally:
            self.assigns = held

    def binary(self, node: Any) -> Value:
        parts, operators = [], []
        while node is not None and node.type == "binary_expression":
            parts.append(node.child_by_field_name("right"))
            operators.append(textread.text(node.child_by_field_name("operator")))
            node = node.child_by_field_name("left")
        held, before = self.value(node), node
        for part, operator in zip(reversed(parts), reversed(operators), strict=True):
            if operator in ("||", "&&", "??"):
                chosen = self.tested(before, operator == "&&") if operator != "??" and before is node else {}
                other = self.under(chosen, lambda part=part: self.branch(lambda: self.value(part)))
                held = fv.either((held, other)) if operator != "&&" else other
                continue
            other = self.value(part)
            if operator == "+":
                held = self.concat((held, other)) if held.texts or other.texts else Value(origins=fv.join((held, other)).origins)
            elif operator in ("^", "|", "&", "<<", ">>", ">>>", "-", "*", "/", "%"):
                held = Value(origins=fv.join((held, other)).origins)
            else:
                held = NOTHING
        return held

    def object(self, node: Any) -> Value:
        fields, rest = [], []
        for child in textread.kids(node):
            if child.type == "pair":
                key = child.child_by_field_name("key")
                name = textread.text(key).strip("\"'") if key is not None and key.type != "computed_property_name" else ""
                fields.append((name, self.value(child.child_by_field_name("value"))))
            elif child.type == "shorthand_property_identifier":
                fields.append((textread.js_identifier(child), self.value(child)))
            elif child.type == "method_definition":
                self.define(child, method=True)
            elif child.type == "spread_element":
                inner = fv.join(self.value(part) for part in textread.kids(child))
                if isinstance(inner.target, Fields):
                    fields += inner.target.values
                rest.append(inner)
        joined = fv.join((*(self.sealed(value) for _, value in fields), *rest))
        return Value(origins=joined.origins, target=Fields(tuple(fields)))

    def arguments(self, node: Any) -> tuple[list[Value], list[Any]]:
        args: list[Value] = []
        nodes: list[Any] = []
        if node is not None and node.type == "template_string":  # $`command ${x}`
            return [self.value(node)], [node]
        for child in textread.kids(node) if node is not None else []:
            if child.type == "spread_element":
                inner = fv.join(self.value(part) for part in textread.kids(child))
                spread = list(inner.target.values) if isinstance(inner.target, Items) else [inner]
                args += spread
                nodes += [child] * len(spread)
            elif child.type != "comment":
                args.append(self.value(child))
                nodes.append(child)
        return args, nodes

    def call(self, node: Any) -> Value:
        function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        receiver, method, base = None, "", None
        while function.type in ("parenthesized_expression", "non_null_expression") and textread.kids(function):
            function = textread.kids(function)[0]
        if function.type == "member_expression":
            base = function.child_by_field_name("object")
            receiver, method = self.value(base), textread.js_identifier(function.child_by_field_name("property"))
            name = _named(f"{receiver.name}.{method}") if receiver.name and receiver.name not in _MARKS else f"{method}" if base.type == "this" else ""
            if receiver.name == "" and base.type == "identifier" and self.scope.get(self.identifier(base)) is None:
                name = _named(f"{self.identifier(base)}.{method}")
            held = Value(name=name)
            if (receiver.name == "<self>" or isinstance(receiver.target, Class)) and (stored := self.field(receiver.target if isinstance(receiver.target, Class) else None, method)) is not None:
                held = stored
            elif isinstance(receiver.target, Fields) and (stored := receiver.target.get(method)) is not None and isinstance(stored.target, Function):
                held = stored
        elif function.type == "import":
            held = Value(name="import")
        elif function.type == "identifier" and self.identifier(function) == "await":  # `await (x)`: the grammar reads a call
            return fv.join(self.arguments(arguments)[0])
        else:
            held = self.value(function)
        args, nodes = self.arguments(arguments)
        if held.name in ("$", "zx.$", "execa.$", "bun.$", "Bun.$") and arguments is not None and arguments.type == "template_string":
            held = Value(name="child_process.exec")
        return self.called(node, held, receiver, base, method, args, {}, nodes)

    def made(self, node: Any) -> Value:
        """`new X(...)`."""
        held = self.value(node.child_by_field_name("constructor"))
        args, nodes = self.arguments(node.child_by_field_name("arguments"))
        return self.called(node, held, None, None, "", args, {}, nodes)
