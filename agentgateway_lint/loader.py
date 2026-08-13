"""Config loading for agentgateway-lint.

The core is stdlib-only. agentgateway configs are usually block-style YAML, and
JSON is treated as fully equivalent by agentgateway itself. This module reads
JSON natively (via the stdlib), and reads the block-style YAML subset used by
agentgateway configs with a small built-in parser. If a file uses YAML features
outside that subset, the parser raises a clear error and suggests installing
PyYAML, which is used automatically when present.
"""

from __future__ import annotations

import json
import re
from typing import Any, List, Tuple


class ConfigError(Exception):
    """Raised when a config file cannot be parsed at all."""


def load(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    return loads(text, filename=path)


def loads(text: str, filename: str = "<string>") -> Any:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError("%s: invalid JSON: %s" % (filename, exc))
    # Prefer PyYAML when available, since it is a complete implementation.
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text)
    except ImportError:
        pass
    except Exception as exc:  # pragma: no cover - depends on optional dep
        raise ConfigError("%s: invalid YAML: %s" % (filename, exc))
    try:
        return _parse_block_yaml(text)
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(
            "%s: could not parse as YAML with the built-in reader (%s). "
            "Install PyYAML for full YAML support, or provide JSON." % (filename, exc)
        )


# --- built-in block-style YAML subset ---------------------------------------

_SCALAR_INT = re.compile(r"^[+-]?\d+$")
_SCALAR_FLOAT = re.compile(r"^[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?$")


def _strip_comment(line: str) -> str:
    out = []
    quote = None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out)


def _scalar(raw: str) -> Any:
    value = raw.strip()
    if value == "" or value == "~" or value.lower() == "null":
        return None
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if value == "{}":
        return {}
    if value == "[]":
        return []
    if _SCALAR_INT.match(value):
        return int(value)
    if _SCALAR_FLOAT.match(value):
        return float(value)
    return value


def _tokenize(text: str) -> List[Tuple[int, str]]:
    tokens = []
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if line.strip() == "":
            continue
        if line.lstrip().startswith("---") or line.lstrip().startswith("%"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        tokens.append((indent, line.strip()))
    return tokens


def _parse_block_yaml(text: str) -> Any:
    tokens = _tokenize(text)
    if not tokens:
        return None
    value, index = _parse_node(tokens, 0, tokens[0][0])
    if index != len(tokens):
        raise ConfigError("unexpected content at line block %d" % index)
    return value


def _parse_node(tokens: List[Tuple[int, str]], index: int, indent: int):
    if index >= len(tokens):
        return None, index
    _, content = tokens[index]
    if content.startswith("- "):
        return _parse_sequence(tokens, index, indent)
    if content == "-":
        return _parse_sequence(tokens, index, indent)
    return _parse_mapping(tokens, index, indent)


def _parse_sequence(tokens, index, indent):
    items = []
    while index < len(tokens):
        cur_indent, content = tokens[index]
        if cur_indent < indent:
            break
        if cur_indent > indent:
            raise ConfigError("bad indentation in sequence")
        if not (content == "-" or content.startswith("- ")):
            break
        remainder = content[1:].strip()
        if remainder == "":
            child_indent = tokens[index + 1][0] if index + 1 < len(tokens) else indent + 2
            value, index = _parse_node(tokens, index + 1, child_indent)
            items.append(value)
        elif ":" in _split_key_candidate(remainder):
            # inline mapping starting on the dash line
            synthetic = [(indent + 2, remainder)]
            j = index + 1
            while j < len(tokens) and tokens[j][0] > indent:
                synthetic.append((tokens[j][0], tokens[j][1]))
                j += 1
            value, _ = _parse_mapping(synthetic, 0, indent + 2)
            items.append(value)
            index = j
        else:
            items.append(_scalar(remainder))
            index += 1
    return items, index


def _split_key_candidate(text: str) -> str:
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ":":
            return text
    return ""


def _parse_mapping(tokens, index, indent):
    result = {}
    while index < len(tokens):
        cur_indent, content = tokens[index]
        if cur_indent < indent:
            break
        if cur_indent > indent:
            raise ConfigError("bad indentation in mapping")
        if content.startswith("- ") or content == "-":
            break
        key, sep, rest = _split_kv(content)
        if not sep:
            raise ConfigError("expected 'key: value' but got %r" % content)
        rest = rest.strip()
        if rest == "":
            if index + 1 < len(tokens) and tokens[index + 1][0] > indent:
                child_indent = tokens[index + 1][0]
                value, index = _parse_node(tokens, index + 1, child_indent)
            else:
                value = None
                index += 1
            result[key] = value
        else:
            result[key] = _scalar(rest)
            index += 1
    return result, index


def _split_kv(content: str):
    quote = None
    for i, ch in enumerate(content):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ":":
            if i + 1 >= len(content) or content[i + 1] == " ":
                key = content[:i].strip()
                if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
                    key = key[1:-1]
                return key, True, content[i + 1 :]
    return content, False, ""
