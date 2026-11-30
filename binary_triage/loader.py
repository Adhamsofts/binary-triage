"""The only place a sample is opened. Read-only, binary, never executed."""
import hashlib
import os
import stat

from .errors import ParseError

DEFAULT_MAX_SIZE = 256 * 1024 * 1024


def load_sample(path, max_size=DEFAULT_MAX_SIZE):
    """Return the bytes of a regular file. Refuses directories, devices, pipes."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ParseError("cannot read %s: %s" % (path, exc.strerror or exc))
    if not stat.S_ISREG(st.st_mode):
        raise ParseError("%s is not a regular file" % path)
    if st.st_size > max_size:
        raise ParseError("%s is %d bytes, above the %d byte limit (--max-size)" % (path, st.st_size, max_size))
    with open(path, "rb") as fh:
        return fh.read()


def digests(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest()}
