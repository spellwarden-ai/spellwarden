"""The string constants CPython 3.15 folds in six standard-library files (patch round 6), in the same shapes."""


class Runner:
    DIVIDER = "*" * 70  # doctest.py
    separator1 = '=' * 70  # unittest/runner.py
    separator2 = '-' * 70


def heading(colors):
    print(f"\n{colors.BOLD_BLUE}{'='*50}{colors.RESET}")  # profiling/sampling/sample.py


def hint(message):
    message += (". Site initialization is disabled, did you forget to "
        + "add the site-packages directory to sys.path "
        + "or to enable your virtual environment?")  # traceback.py
    return message


def check(field):
    raise ValueError(
        '_fields_ must be a sequence of (name, C type) pairs '
        + 'or (name, C type, bit size) triples')  # ctypes/_layout.py


def rows(flags):
    fmt = '            <tr><td class="diff_next"%s>%s</td>%s' + \
          '<td class="diff_next">%s</td>%s</tr>\n'  # difflib.py
    return [fmt % flag for flag in flags]
