#!/usr/bin/env python3
"""Stock Shelly Smart Plug controller (Gen2/3/4 RPC + Gen1 HTTP fallback).

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

sys.dont_write_bytecode = True


def _digest_header(
    method, uri, realm, nonce, qop, user, password, algo="SHA-256"
):
    if "256" not in algo.upper():
        raise ValueError(f"unsupported Shelly digest algorithm: {algo}")

    def hx(text):
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    ha1 = hx(f"{user}:{realm}:{password}")
    ha2 = hx(f"{method}:{uri}")
    nc = "00000001"
    cnonce = os.urandom(8).hex()
    if qop:
        resp = hx(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
        qop_part = f', qop=auth, nc={nc}, cnonce="{cnonce}"'
    else:
        resp = hx(f"{ha1}:{nonce}:{ha2}")
        qop_part = ""
    return (
        f'Digest username="{user}", realm="{realm}", '
        f'nonce="{nonce}", uri="{uri}", algorithm={algo}, '
        f'response="{resp}"{qop_part}'
    )


def _parse_digest_challenge(hdr):
    fields = {}
    for m in re.finditer(r'([a-zA-Z0-9_-]+)=("([^"]*)"|([^,\s]+))', hdr):
        fields[m.group(1).lower()] = (
            m.group(3) if m.group(3) is not None else m.group(4)
        )
    return fields


_HOST_RE = re.compile(r"^[a-zA-Z0-9._:\[\]-]{1,253}$")
_MAX_RESP_BYTES = 65536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refusing HTTP redirect to {newurl}",
            headers,
            fp,
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


class ShellyPlug:
    """Controls a stock Shelly smart plug over HTTPS (default) or opt-in HTTP."""

    def __init__(
        self,
        host,
        switch_id=0,
        port=None,
        username="admin",
        password="",
        timeout=10.0,
        use_tls=True,
    ):
        clean_host = host.strip()
        tls = bool(use_tls)
        if clean_host.startswith("https://"):
            clean_host = clean_host[len("https://") :]
            tls = True
        elif clean_host.startswith("http://"):
            clean_host = clean_host[len("http://") :]
            tls = False
        clean_host = clean_host.rstrip("/")
        if not _HOST_RE.fullmatch(clean_host):
            raise ValueError(f"invalid Shelly host: {host!r}")
        self.host = clean_host
        self.switch_id = int(switch_id)
        self.use_tls = tls
        if not self.use_tls and self.host not in ("127.0.0.1", "localhost", "::1"):
            print(
                f"Warning: Shelly plug {self.host} using cleartext HTTP "
                "(enable plug_https=true or TLS).",
                file=sys.stderr,
            )
        self.port = int(port if port is not None else (443 if tls else 80))
        if self.port < 1 or self.port > 65535:
            raise ValueError(f"invalid Shelly port: {self.port}")
        self.username = username
        self.password = password or os.environ.get(
            "DIOSIX_HIL_PLUG_PASSWORD", ""
        )
        self.timeout = float(timeout)

    def _base(self):
        scheme = "https" if self.use_tls else "http"
        return f"{scheme}://{self.host}:{self.port}"

    def _http(self, method, path, body=None):
        url = self._base() + path
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(
            url, data=data, method=method, headers=headers
        )
        try:
            with _OPENER.open(req, timeout=self.timeout) as resp:
                raw = resp.read(_MAX_RESP_BYTES + 1)
                if len(raw) > _MAX_RESP_BYTES:
                    raise ValueError("Shelly response exceeded size cap")
                return resp.status, json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 401 and self.password:
                ch = e.headers.get("WWW-Authenticate", "")
                if ch.lower().startswith("digest"):
                    f = _parse_digest_challenge(ch)
                    headers["Authorization"] = _digest_header(
                        method,
                        path,
                        f.get("realm", ""),
                        f.get("nonce", ""),
                        f.get("qop", ""),
                        self.username,
                        self.password,
                        f.get("algorithm", "SHA-256"),
                    )
                    req2 = urllib.request.Request(
                        url, data=data, method=method, headers=headers
                    )
                    with _OPENER.open(req2, timeout=self.timeout) as resp2:
                        raw2 = resp2.read(_MAX_RESP_BYTES + 1)
                        if len(raw2) > _MAX_RESP_BYTES:
                            raise ValueError(
                                "Shelly response exceeded size cap"
                            )
                        return resp2.status, json.loads(raw2.decode("utf-8"))
            raise

    def device_info(self):
        try:
            _, obj = self._http("GET", "/rpc/Shelly.GetDeviceInfo")
            obj["gen"] = obj.get("gen", 2)
            return obj
        except urllib.error.HTTPError as e:
            if e.code not in (404, 405, 501):
                raise
        _, obj = self._http("GET", "/shelly")
        obj["gen"] = obj.get("gen", 1)
        return obj

    def get_status(self):
        try:
            _, obj = self._http(
                "GET", f"/rpc/Switch.GetStatus?id={self.switch_id}"
            )
            return {
                "output": bool(obj.get("output", False)),
                "apower": float(obj.get("apower", 0.0)),
                "gen": 2,
            }
        except urllib.error.HTTPError as e:
            if e.code not in (404, 405, 501):
                raise
        _, obj = self._http("GET", f"/relay/{self.switch_id}")
        return {
            "output": bool(obj.get("ison", False)),
            "apower": float(obj.get("power", 0.0)),
            "gen": 1,
        }

    def set_power(self, on):
        state = bool(on)
        try:
            _, obj = self._http(
                "POST",
                "/rpc/Switch.Set",
                {"id": self.switch_id, "on": state},
            )
            was_on = bool(obj.get("was_on", False))
            return {"on": state, "was_on": was_on, "gen": 2}
        except urllib.error.HTTPError as e:
            if e.code not in (404, 405, 501):
                raise
        turn = "on" if state else "off"
        _, obj = self._http("GET", f"/relay/{self.switch_id}?turn={turn}")
        return {"on": bool(obj.get("ison", state)), "gen": 1}

    def power_cycle(self, off_sec=2.0):
        self.set_power(False)
        time.sleep(float(off_sec))
        return self.set_power(True)


def main():
    parser = argparse.ArgumentParser(description="Control a stock Shelly plug")
    parser.add_argument("--host", required=True, help="Shelly plug IP/host")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument(
        "--insecure-http",
        action="store_true",
        help="Allow cleartext HTTP instead of default HTTPS",
    )
    parser.add_argument("--switch-id", type=int, default=0)
    parser.add_argument("--user", default="admin")
    parser.add_argument(
        "--password-file",
        default="",
        help="Read Shelly password from a 0600 file (or set DIOSIX_HIL_PLUG_PASSWORD)",
    )
    parser.add_argument(
        "--action",
        choices=("status", "info", "on", "off", "cycle"),
        default="status",
    )
    parser.add_argument("--off-sec", type=float, default=2.0)
    args = parser.parse_args()

    password = os.environ.get("DIOSIX_HIL_PLUG_PASSWORD", "")
    if args.password_file:
        with open(args.password_file, "r", encoding="utf-8") as pf:
            password = pf.read().strip()

    plug = ShellyPlug(
        args.host,
        switch_id=args.switch_id,
        port=args.port,
        username=args.user,
        password=password,
        use_tls=not args.insecure_http,
    )
    if args.action == "info":
        res = plug.device_info()
    elif args.action == "status":
        res = plug.get_status()
    elif args.action == "on":
        res = plug.set_power(True)
    elif args.action == "off":
        res = plug.set_power(False)
    else:
        res = plug.power_cycle(args.off_sec)
    print(json.dumps(res))


if __name__ == "__main__":
    main()
