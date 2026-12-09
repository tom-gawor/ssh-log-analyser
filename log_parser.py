import re

FAILED_RE = re.compile(
    r"(?P<time>\w{3}\s+\d+\s[\d:]{8}).*Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_line(line):
    """Return {'time', 'user', 'ip'} for a failed-login line, else None."""
    match = FAILED_RE.search(line)
    return match.groupdict() if match else None