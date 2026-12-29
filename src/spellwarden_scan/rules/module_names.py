"""2.0.0: the names of all modules that come with Python 3.11 to 3.14. A file of a package with such a name can be loaded in the place of the module. Written out, so that
a scan says the same on every version of Python; `tests/test_2_0_0_told_apart.py` holds the list against the Python it runs on."""
from __future__ import annotations

import re

from spellwarden_scan.rules.may_match import Sought

NAMES = frozenset("""
__future__ _abc _aix_support _android_support _apple_support _ast _ast_unparse _asyncio _bisect _blake2 _bootsubprocess _bz2 _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp
_codecs_kr _codecs_tw _collections _collections_abc _colorize _compat_pickle _compression _contextvars _crypt _csv _ctypes _curses _curses_panel _datetime _dbm _decimal _elementtree
_frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq _hmac _imp _interpchannels _interpqueues _interpreters _io _ios_support _json _locale _lsprof _lzma _markupbase
_md5 _msi _multibytecodec _multiprocessing _opcode _opcode_metadata _operator _osx_support _overlapped _pickle _posixshmem _posixsubprocess _py_abc _py_warnings _pydatetime _pydecimal _pyio
_pylong _pyrepl _queue _random _remote_debugging _scproxy _sha1 _sha2 _sha256 _sha3 _sha512 _signal _sitebuiltins _socket _sqlite3 _sre _ssl _stat _statistics _string _strptime _struct
_suggestions _symtable _sysconfig _thread _threading_local _tkinter _tokenize _tracemalloc _types _typing _uuid _warnings _weakref _weakrefset _winapi _wmi _zoneinfo _zstd abc aifc
annotationlib antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop
collections colorsys compileall compression concurrent configparser contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest
email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac
html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder
msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev pathlib pdb pickle pickletools pipes pkgutil platform plistlib poplib
posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors
shelve shlex shutil signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess sunau
symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo
types typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
""".split())
_ANY = "|".join(sorted(NAMES))
_WITH_PARTS = "collections|encodings|html|importlib|json|pathlib|re|string|urllib|xml"  # packages that a program which takes data apart loads parts of
_FILE = r"(?:\.[\w-]{1,80}){0,2}\.(?:pyc?|pyd|so)"  # `html.py`, `html.cpython-312-x86_64-linux-gnu.so`, `html.cp312-win_amd64.pyd`
_PATH = re.compile(rf"(?i:(?:^|/)(?:(?:{_ANY})(?:{_FILE}|/__init__{_FILE})|(?:{_WITH_PARTS})(?:/[\w-]{{1,80}}){{1,3}}{_FILE})\Z)")
_TOLD = Sought(re.compile(rf"(?i:(?<![\w-])(?:(?:{_ANY})(?:{_FILE}\b|/__init__\b)|(?:{_WITH_PARTS})(?:/[\w-]{{1,80}}){{1,3}}{_FILE}\b))"))


def takes_a_place(path: str) -> bool:
    """A file under this path can be loaded in the place of a module."""
    return _PATH.search(path) is not None


def is_told(text: str) -> bool:
    """The text names such a file."""
    return _TOLD.matches(text)


__all__ = ["NAMES", "is_told", "takes_a_place"]
