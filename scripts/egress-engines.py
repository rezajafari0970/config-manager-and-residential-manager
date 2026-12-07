"""Built-in, release-pinned runtime drivers for Residential investigations."""
import base64
from collections.abc import Callable
from functools import partial
import ipaddress
import json
from types import MappingProxyType
from typing import NamedTuple


XRAY_CORES = (
    ("xray-26.11.9", "/opt/config-repair/core-26.11.9/xray", "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"),
    ("xray-26.10.31", "/opt/config-repair/core-26.10.31/xray", "cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1"),
    ("xray-26.7.28", "/opt/config-repair/core-26.7.28/xray", "64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d"),
    ("xray-26.5.9", "/opt/config-repair/core-26.5.9/xray", "b2c525e082cf2fef460499c88838d355f0b9bfb5a00bdb3eaa99b6af63825006"),
)
SING_BOX_CORES = (
    ("sing-box-1.14.4", "/opt/config-repair/sing-box-1.14.4/sing-box", "1264361b5f8868c8768f7555d3e77e20118bf503c41ac08bb290a0d99056aa3a"),
)


class Engine(NamedTuple):
    candidates: Callable
    runtime: Callable
    mounts: Callable
    command: Callable


def xray_candidates(plan):
    # The oldest approved core can run public plaintext VLESS unchanged.
    try:
        data = base64.b64decode(plan["variants"][0]["config"], validate=True)
        for outbound in json.loads(data).get("outbounds", []):
            if outbound.get("protocol") != "vless":
                continue
            if outbound.get("streamSettings", {}).get("security", "none") not in ("", "none"):
                continue
            settings = outbound.get("settings", {})
            servers = settings.get("vnext", [])
            if settings.get("address"):
                servers = [{"address": settings["address"], "users": [settings]}]
            for server in servers:
                address = server.get("address", "")
                try:
                    public = ipaddress.ip_address(address).is_global
                except ValueError:
                    public = bool(address) and address.lower() != "localhost" and not address.lower().endswith((".localhost", ".local"))
                if public and all(user.get("encryption", "none") in ("", "none") for user in server.get("users", [])):
                    return XRAY_CORES[-1:] + XRAY_CORES[:-1]
    except (ValueError, KeyError, TypeError):
        pass
    return XRAY_CORES


def sing_box_runtime(config, lab):
    listeners = config.get("inbounds", [])
    if not all(isinstance(listener, dict) for listener in listeners):
        raise ValueError("native_probe_listener_missing")
    if not any(listener.get("type") == "socks" and listener.get("listen") == "127.0.0.1"
               and listener.get("listen_port") == 10808 for listener in listeners):
        raise ValueError("native_probe_listener_missing")
    if any(listener.get("listen") != "127.0.0.1" for listener in listeners):
        raise ValueError("nonloopback_listener_not_qualified")
    return lab.native_endpoints(config), config


def sing_box_mounts(_box):
    loader = "/lib64/ld-linux-x86-64.so.2"
    mounts = ["--ro-bind", loader, loader]
    for name in ("libdl.so.2", "libpthread.so.0", "libc.so.6"):
        mounts.extend(("--ro-bind", "/usr/lib/x86_64-linux-gnu/" + name, "/lib/x86_64-linux-gnu/" + name))
    return mounts


def builtin_engines(lab, scope):
    # Only identifiers resolve from the plan. Paths, hashes and commands belong
    # to the trusted release and cannot be provided by a source configuration.
    return MappingProxyType({
        "xray": Engine(xray_candidates, partial(scope.runtime, lab=lab),
                       lab.Sandbox.core_mounts, lab.Sandbox.core_command),
        "sing-box": Engine(lambda plan: SING_BOX_CORES, partial(sing_box_runtime, lab=lab),
                           sing_box_mounts, lambda box, test: ["/xray", "check" if test else "run", "-c", "/config.json"]),
    })
