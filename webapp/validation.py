"""Upload validation. Cheap header checks only; the engine does the real parsing."""
import struct

PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class ValidationError(ValueError):
    """Raised with a message that is safe to show to the user."""


def check_pcap_header(path):
    with open(path, "rb") as f:
        head = f.read(24)
    if len(head) < 24:
        raise ValidationError("The file is too small to be a valid PCAP capture.")
    magic = head[:4]
    if magic == PCAPNG_MAGIC:
        raise ValidationError("This is a pcapng file. The analysis engine reads classic .pcap only. "
                              "In Wireshark use File > Save As > Wireshark/tcpdump (.pcap).")
    if magic not in PCAP_MAGICS:
        raise ValidationError("This file is not a valid PCAP capture (unrecognised file header).")
    end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    major = struct.unpack(end + "H", head[4:6])[0]
    if major != 2:
        raise ValidationError("Unsupported PCAP version in the file header.")
