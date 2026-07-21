import base64
import random
from urllib.parse import quote, unquote


def url_encode(s):
    return quote(s)


def double_url_encode(s):
    return quote(quote(s))


def html_entity_encode(s):
    out = ""
    for c in s:
        out += "&#x%02X;" % ord(c)
    return out


def unicode_escape_js(s):
    out = ""
    for c in s:
        out += "\\u%04X" % ord(c)
    return out


def fromcharcode(s):
    parts = ",".join(str(ord(c)) for c in s)
    return "String.fromCharCode(%s)" % parts


def base64_wrap(s):
    encoded = base64.b64encode(s.encode()).decode()
    return "eval(atob('%s'))" % encoded


def hex_entity(s):
    out = ""
    for c in s:
        out += "&#x%04x;" % ord(c)
    return out


def mixed_case(s):
    out = ""
    for c in s:
        if c.isalpha() and random.randint(0, 1):
            out += c.upper()
        else:
            out += c
    return out


def encode_payload(payload, method="none"):
    if method == "none":
        return payload
    elif method == "url":
        return url_encode(payload)
    elif method == "double_url":
        return double_url_encode(payload)
    elif method == "html_entity":
        return html_entity_encode(payload)
    elif method == "unicode_js":
        return unicode_escape_js(payload)
    elif method == "fromcharcode":
        return fromcharcode(payload)
    elif method == "base64":
        return base64_wrap(payload)
    elif method == "hex_entity":
        return hex_entity(payload)
    elif method == "mixed_case":
        return mixed_case(payload)
    return payload


ENCODINGS = [
    "none",
    "url",
    "double_url",
    "html_entity",
    "hex_entity",
]

WAF_BYPASS_ENCODINGS = [
    "mixed_case",
    "url",
    "double_url",
    "html_entity",
    "unicode_js",
    "fromcharcode",
    "base64",
    "hex_entity",
]



