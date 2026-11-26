"""Builders for SYNTHETIC, HARMLESS test packages.

Packages are generated in memory at test time. They contain only JSON
manifests and inert text; nothing is ever installed or executed.
"""

from __future__ import annotations

import io
import json
import struct
import zipfile
from typing import Iterable, Union

Entry = tuple[Union[str, zipfile.ZipInfo], bytes]


def build_zip(entries: Iterable[Entry], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def crx3(zip_bytes: bytes, header: bytes = b"synthetic-header-not-a-signature") -> bytes:
    return b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_bytes


def crx2(zip_bytes: bytes, pubkey: bytes = b"fake-pubkey", sig: bytes = b"fake-sig") -> bytes:
    return b"Cr24" + struct.pack("<III", 2, len(pubkey), len(sig)) + pubkey + sig + zip_bytes


def js(obj: object) -> bytes:
    return json.dumps(obj).encode()


BROWSER_MV3 = {
    "manifest_version": 3,
    "name": "Synthetic Test Extension",
    "version": "1.0.0",
    "permissions": ["storage", "tabs"],
    "host_permissions": ["https://api.example.com/*"],
    "background": {"service_worker": "sw.js"},
}

VSCODE_PKG = {
    "name": "synthetic-ext",
    "displayName": "Synthetic Editor Extension",
    "publisher": "synthetic-publisher",
    "version": "0.0.1",
    "engines": {"vscode": "^1.80.0"},
    "main": "./out/extension.js",
    "activationEvents": ["onLanguage:python"],
    "contributes": {"commands": [{"command": "synthetic.hello", "title": "Hello"}]},
}
