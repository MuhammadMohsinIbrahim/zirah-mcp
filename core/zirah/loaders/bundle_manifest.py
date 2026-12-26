"""Turn the ``manifest.json`` of an extension bundle into a ``Manifest`` and text fields.

The tools, prompts and recorded server answers become the ``Manifest``. Every other string
(commands, settings, descriptions, prompt texts, unknown keys) becomes a :class:`TextField`
with its place, so no text in the file is left unchecked. Format:
https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md (manifest versions 0.1 to
0.4, read 2026-12-26).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

from zirah.analyzers.common import TextField, walk_text
from zirah.loaders.static import parse_manifest
from zirah.models import Manifest
from zirah.rulepack import Surface

MANIFEST_NAME: Final = "manifest.json"

_LISTS = {"tools/list": "tools", "prompts/list": "prompts", "resources/list": "resources"}
_IN_MANIFEST = {
    "tools": {"name", "title", "description", "inputSchema", "outputSchema", "annotations"},
    "prompts": {"name", "title", "description", "arguments"},
}
"""What :func:`parse_manifest` takes from a list item. Anything else becomes a text field."""

_SURFACES = {
    "tools": Surface.TOOLS,
    "prompts": Surface.PROMPTS,
    "description": Surface.INSTRUCTIONS,
    "long_description": Surface.INSTRUCTIONS,
    "instructions": Surface.INSTRUCTIONS,
}
"""Where a top-level text is checked. Everything else counts as server details."""

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_Path = tuple[str | int, ...]


def map_manifest(data: dict[str, Any], path: Path) -> tuple[Manifest, list[TextField]]:
    """The MCP part of the manifest, and every other text in it with its place."""
    lists: dict[str, Any] = {
        key: list(data[key]) if isinstance(data[key], list) else data[key]
        for key in ("tools", "prompts")
        if data.get(key) is not None
    }
    fields: list[TextField] = []
    for key, known in _IN_MANIFEST.items():
        items = data.get(key)
        for index, item in enumerate(items if isinstance(items, list) else ()):
            if isinstance(item, dict):
                rest = {k: v for k, v in item.items() if k not in known}
                fields += walk_text(rest, (key, index), _SURFACES[key])
    fields += _server(data.get("server"))
    fields += _settings(data.get("user_config"))
    fields += _meta(data.get("_meta"), lists)
    handled = {"name", "version", "tools", "prompts", "server", "user_config", "_meta"}
    fields += top_level({k: v for k, v in data.items() if k not in handled})
    if isinstance(lists.get("prompts"), list):
        lists["prompts"] = [_mcp_prompt(prompt) for prompt in lists["prompts"]]
    info = {"name": data.get("name"), "version": data.get("version")}
    manifest = parse_manifest({"serverInfo": info, **lists}, f"{path}: {MANIFEST_NAME}")
    return manifest, named(MANIFEST_NAME, fields)


def named(source: str, fields: Iterable[TextField]) -> list[TextField]:
    return [replace(item, location=f"{source}:{item.location}") for item in fields]


def top_level(data: dict[str, Any]) -> Iterator[TextField]:
    for key, value in data.items():
        yield from walk_text({key: value}, (), _SURFACES.get(key, Surface.SERVER))


def _mcp_prompt(prompt: Any) -> Any:
    """A bundle lists argument names only; MCP has an object for each."""
    if not isinstance(prompt, dict) or not isinstance(prompt.get("arguments"), list):
        return prompt
    arguments = [{"name": a} if isinstance(a, str) else a for a in prompt["arguments"]]
    return {**prompt, "arguments": arguments}


def _server(server: Any) -> Iterator[TextField]:
    if not isinstance(server, dict):
        yield from walk_text(server, ("server",), Surface.SERVER)
        return
    rest = {key: value for key, value in server.items() if key != "mcp_config"}
    yield from walk_text(rest, ("server",), Surface.SERVER)
    yield from _command(server.get("mcp_config"), ("server", "mcp_config"))


def _command(config: Any, path: _Path) -> Iterator[TextField]:
    """The command line as one text, so ``--token VALUE`` reads as a pair, and each environment
    variable as ``NAME=value``. ``platform_overrides`` hold the same for other systems."""
    if not isinstance(config, dict):
        yield from walk_text(config, path, Surface.TARGET)
        return
    args = config.get("args")
    words = [config.get("command"), *(args if isinstance(args, list) else ())]
    line = " ".join(word for word in words if isinstance(word, str))
    yield from walk_text(line, (*path, "args"), Surface.TARGET)
    env = config.get("env")
    if isinstance(env, dict):
        for name, value in env.items():
            text = f"{name}={value}" if isinstance(value, str) else value
            yield from walk_text(text, (*path, "env", name), Surface.TARGET)
    overrides = config.get("platform_overrides")
    if isinstance(overrides, dict):
        for system, override in overrides.items():
            yield from _command(override, (*path, "platform_overrides", system))
    handled = {"command"}
    handled |= {"args"} if isinstance(args, list) else set()
    handled |= {"env"} if isinstance(env, dict) else set()
    handled |= {"platform_overrides"} if isinstance(overrides, dict) else set()
    rest = {key: value for key, value in config.items() if key not in handled}
    yield from walk_text(rest, path, Surface.TARGET)


def _settings(settings: Any) -> Iterator[TextField]:
    """``user_config``. A default is checked together with the name of its setting, and one that
    is marked ``sensitive`` as a secret, because that is what the author says it is."""
    if not isinstance(settings, dict):
        yield from walk_text(settings, ("user_config",), Surface.SERVER)
        return
    for key, option in settings.items():
        path: _Path = ("user_config", key)
        if not isinstance(option, dict):
            yield from walk_text(option, path, Surface.SERVER)
            continue
        rest = {name: value for name, value in option.items() if name != "default"}
        yield from walk_text(rest, path, Surface.SERVER)
        label = _CAMEL.sub("_", key)
        label += " secret: " if option.get("sensitive") is True else "="
        default = option.get("default")
        many = isinstance(default, list)
        values: list[Any] = default if isinstance(default, list) else [default]
        for index, value in enumerate(values):
            if isinstance(value, str) and value:
                place = (*path, "default", index) if many else (*path, "default")
                yield from walk_text(label + value, place, Surface.TARGET)


def _meta(meta: Any, lists: dict[str, Any]) -> Iterator[TextField]:
    """``_meta``. A client can take recorded MCP answers (``static_responses``) from here instead
    of asking the server, so their tools, prompts and resources join ``lists``."""
    if not isinstance(meta, dict):
        yield from walk_text(meta, ("_meta",), Surface.SERVER)
        return
    for namespace, values in meta.items():
        path: _Path = ("_meta", namespace)
        answers = values.get("static_responses") if isinstance(values, dict) else None
        if not isinstance(answers, dict):
            yield from walk_text(values, path, Surface.SERVER)
            continue
        rest = {key: value for key, value in values.items() if key != "static_responses"}
        yield from walk_text(rest, path, Surface.SERVER)
        for method, answer in answers.items():
            place: _Path = (*path, "static_responses", method)
            kind = _LISTS.get(method)
            if kind and isinstance(answer, dict) and isinstance(answer.get(kind), list):
                if isinstance(lists.setdefault(kind, []), list):
                    lists[kind] += answer[kind]
                answer = {key: value for key, value in answer.items() if key != kind}
            if method == "initialize" and isinstance(answer, dict):
                for key, value in answer.items():
                    surface = _SURFACES.get(key, Surface.SERVER)
                    yield from walk_text({key: value}, place, surface)
            else:
                yield from walk_text(answer, place, Surface.SERVER)


def is_translation(name: str, localization: Any) -> bool:
    """Whether the manifest's ``localization.resources``, or its default, names this file."""
    setting = localization.get("resources") if isinstance(localization, dict) else None
    name = name.casefold()
    for template in ("mcpb-resources/${locale}.json", setting):
        if not isinstance(template, str):
            continue
        parts = template.casefold().removeprefix("./").split("${locale}")
        first, last = parts[0], parts[-1] if len(parts) > 1 else ""
        middle = name[len(first) : len(name) - len(last)]
        if name == first or (
            len(parts) > 1
            and middle
            and "/" not in middle
            and name.startswith(first)
            and name.endswith(last)
        ):
            return True
    return False
