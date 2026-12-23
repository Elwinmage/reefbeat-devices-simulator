#!/usr/bin/env python3
"""Point an installed seneye integration at the Seneye simulator.

    python3 seneye-patch-integration.py /config/custom_components/seneye http://192.168.0.97:8443
    python3 seneye-patch-integration.py /config/custom_components/seneye --revert

The integration (krisrice1990-alt/seneye) has the cloud addresses built in:
``API_BASE`` in api.py for the readings, ``WEB_BASE`` in web.py for the
light spectrum read from the seneye.me website. The website client also
refuses any host but Seneye's and upgrades every address to https on port
443, so pointing ``WEB_BASE`` at the simulator is not enough on its own.

This script, standard library only, so it runs inside the Home Assistant
container:

- keeps the original files once, as ``api.py.sim-orig`` / ``web.py.sim-orig``;
- sets ``API_BASE`` and ``WEB_BASE`` to the simulator's address;
- appends to web.py a block that lets that one address through, keeping its
  scheme and port, and reads the account name from its dashboard URLs; every
  other host goes through the integration's own checks unchanged.

Run it again after each update of the integration (the update overwrites the
patched files), then restart Home Assistant. ``--revert`` restores the
originals. Never ship a patched integration: it trusts the simulator.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import sys
from urllib.parse import urlsplit

MARKER = "reefbeat-devices-simulator"
SUFFIX = ".sim-orig"

WEB_BLOCK = """

# --- {marker} patch: begin (remove with seneye-patch-integration.py --revert)
_SIM_BASE = urlparse({base!r})


def _sim_port(parsed):
    if parsed.port is not None:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


def _is_sim(parsed):
    return (
        (parsed.hostname or "").lower() == (_SIM_BASE.hostname or "").lower()
        and _sim_port(parsed) == _sim_port(_SIM_BASE)
    )


_sim_original_normalize_allowed_url = _normalize_allowed_url
_sim_original_username_from_url = username_from_url


def _normalize_allowed_url(url):  # noqa: F811 - simulator patch
    parsed = urlparse(url or "")
    if _is_sim(parsed) and not (parsed.username or parsed.password):
        return parsed._replace(
            scheme=_SIM_BASE.scheme, netloc=_SIM_BASE.netloc
        ).geturl()
    return _sim_original_normalize_allowed_url(url)


def username_from_url(url):  # noqa: F811 - simulator patch
    parsed = urlparse(url or "")
    if _is_sim(parsed):
        url = parsed._replace(scheme="https", netloc="www.seneye.me").geturl()
    return _sim_original_username_from_url(url)
# --- {marker} patch: end
"""


def _restore(path: pathlib.Path) -> bool:
    original = path.with_name(path.name + SUFFIX)
    if not original.exists():
        return False
    shutil.copy2(original, path)
    original.unlink()
    return True


def _original(path: pathlib.Path) -> str:
    """The unpatched text, saving it once."""
    backup = path.with_name(path.name + SUFFIX)
    if backup.exists():
        return backup.read_text(encoding="utf-8")
    text = path.read_text(encoding="utf-8")
    if MARKER in text:
        raise SystemExit(f"{path} is patched but {backup.name} is missing")
    shutil.copy2(path, backup)
    return text


def _set_constant(text: str, name: str, value: str, path: pathlib.Path) -> str:
    pattern = re.compile(rf'^{name} = "[^"]*"', re.MULTILINE)
    if not pattern.search(text):
        raise SystemExit(f"{name} not found in {path}: integration changed?")
    return pattern.sub(f'{name} = "{value}"  # {MARKER}', text, count=1)


def patch(directory: pathlib.Path, base: str) -> None:
    api = directory / "api.py"
    web = directory / "web.py"
    if not api.exists():
        raise SystemExit(f"{api} not found: is this the seneye integration?")
    api.write_text(
        _set_constant(_original(api), "API_BASE", base, api), encoding="utf-8"
    )
    print(f"{api}: API_BASE = {base}")
    if not web.exists():
        print(f"{web} not found: version without spectrum, nothing more to do")
        return
    text = _set_constant(_original(web), "WEB_BASE", base, web)
    for needed in ("def _normalize_allowed_url", "def username_from_url"):
        if needed not in text:
            raise SystemExit(f"{needed} not found in {web}: integration changed?")
    web.write_text(text + WEB_BLOCK.format(marker=MARKER, base=base), encoding="utf-8")
    print(f"{web}: WEB_BASE = {base}, simulator address allowed")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("directory", type=pathlib.Path, help="custom_components/seneye")
    parser.add_argument(
        "base", nargs="?", help="simulator address, e.g. http://192.168.0.97:8443"
    )
    parser.add_argument("--revert", action="store_true", help="restore the originals")
    args = parser.parse_args(argv)
    if args.revert:
        done = [
            p.name
            for p in (args.directory / "api.py", args.directory / "web.py")
            if _restore(p)
        ]
        print("restored: " + (", ".join(done) or "nothing (not patched)"))
    else:
        if not args.base:
            parser.error("give the simulator address, or --revert")
        parts = urlsplit(args.base)
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.path not in ("", "/")
        ):
            parser.error("the address looks like http://192.168.0.97:8443")
        patch(args.directory, args.base.rstrip("/"))
    print("Restart Home Assistant to load the change.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
