#!/usr/bin/env python3
"""case.yaml 로더 — 경로 확장(~, ${ENV})과 상대경로는 case 파일 위치 기준."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand(value: str, base: str) -> str:
    value = _ENV.sub(lambda m: os.environ.get(m.group(1), ""), os.path.expanduser(value))
    if not os.path.isabs(value):
        value = os.path.normpath(os.path.join(base, value))
    return value


def _walk(node: Any, base: str, path_keys: tuple[str, ...]) -> Any:
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if isinstance(v, str) and k in path_keys:
                out[k] = _expand(v, base)
            elif isinstance(v, list) and k in path_keys:
                out[k] = [_expand(x, base) if isinstance(x, str) else x for x in v]
            else:
                out[k] = _walk(v, base, path_keys)
        return out
    if isinstance(node, list):
        return [_walk(x, base, path_keys) for x in node]
    return node


@dataclass
class Case:
    name: str
    path: str
    root: str
    adapter: dict = field(default_factory=dict)
    oracle: dict = field(default_factory=dict)
    control: dict = field(default_factory=dict)
    search: dict = field(default_factory=dict)
    budget: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)


def load_case(path: str) -> Case:
    path = os.path.abspath(os.path.expanduser(path))
    with open(path, "rb") as f:
        raw = yaml.safe_load(f) or {}
    base = os.path.dirname(path)
    raw = _walk(raw, base, ("path", "path_template", "wordlist", "cwd", "payload_file"))
    return Case(
        name=raw.get("name") or os.path.splitext(os.path.basename(path))[0],
        path=path,
        root=base,
        adapter=raw.get("adapter") or {},
        oracle=raw.get("oracle") or {},
        control=raw.get("control") or {},
        search=raw.get("search") or {},
        budget=raw.get("budget") or {},
        raw=raw,
    )