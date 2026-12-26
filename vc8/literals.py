"""The names VC8 gives the constants it makes itself: strings (??_C@...) and floating point values (__real@...)."""
import zlib

_LITERAL_SPECIAL = {ord(","): "?0", ord("/"): "?1", ord("\\"): "?2", ord(":"): "?3", ord("."): "?4",
                    ord(" "): "?5", 0x0a: "?6", 0x09: "?7", ord("'"): "?8", ord("-"): "?9"}
NARROW_PREFIX, WIDE_PREFIX_CHARS = 32, 20


def _letters(value):
    """MSVC hex number in A..P digits, no leading zeros (zero is empty)."""
    text = ""
    while value:
        text = chr(65 + (value & 15)) + text
        value >>= 4
    return text


def _encode_number(value):
    return str(value - 1) if 1 <= value <= 10 else _letters(value) + "@"


def _encode_byte(byte):
    char = chr(byte)
    if char.isascii() and (char.isalnum() or char in "_$"):
        return char
    if byte in _LITERAL_SPECIAL:
        return _LITERAL_SPECIAL[byte]
    if 0xe1 <= byte <= 0xfa:
        return "?" + chr(byte - 0xe1 + ord("a"))
    if 0xc1 <= byte <= 0xda:
        return "?" + chr(byte - 0xc1 + ord("A"))
    return "?$" + chr(65 + (byte >> 4)) + chr(65 + (byte & 15))


def literal_crc(data):
    return zlib.crc32(data) ^ 0xffffffff


def literal_name(data, wide):
    """The COMDAT name MSVC gives the string literal whose bytes (terminator included) are `data`."""
    if wide:
        units = data[:2 * WIDE_PREFIX_CHARS]
        shown = b"".join(bytes((units[i + 1], units[i])) for i in range(0, len(units) - 1, 2))
    else:
        shown = data[:NARROW_PREFIX]
    body = "".join(_encode_byte(b) for b in shown)
    return f"??_C@_{int(wide)}{_encode_number(len(data))}{_letters(literal_crc(data))}@{body}@"


def real_name(data):
    return "__real@" + data[::-1].hex()
