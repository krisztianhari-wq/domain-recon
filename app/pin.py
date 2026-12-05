"""IP-hoz kötött (DNS-rebinding-álló) httpx kliens az aktív próbákhoz.

A hostnevet a kapcsolódás pillanatában oldjuk fel, csak az engedélyezett (nyilvános) címeket tartjuk meg,
és pontosan ezek egyikére kapcsolódunk. A Host-fejléc és a TLS SNI/tanúsítvány-ellenőrzés a hostnévre marad
(httpcore a kapcsolat-URL hostnevével indítja a TLS-t), így nincs ellenőrzés–használat közti rés.
Az IPv4-mapped IPv6 cím (::ffff:a.b.c.d) a beágyazott IPv4-ként számít.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket

import httpcore
import httpx


def unmap(ip: str) -> str:
    """::ffff:a.b.c.d → a.b.c.d (különben változatlan)."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ip
    if a.version == 6 and a.ipv4_mapped:
        return str(a.ipv4_mapped)
    return str(a)


class PinnedBackend(httpcore.AsyncNetworkBackend):
    """Egyszer old fel, az `allow(ip)`-t nem teljesítő címeket eldobja, és a megmaradtak egyikére kapcsolódik."""

    def __init__(self, allow):
        self._allow = allow
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise httpcore.ConnectError(f"dns: {e}") from e
        ips = []
        for i in infos:
            ip = i[4][0].split("%")[0]
            if self._allow(unmap(ip)) and ip not in ips:
                ips.append(ip)
        if not ips:
            raise httpcore.ConnectError("blocked: target resolves to a non-public address")
        last: Exception | None = None
        for ip in ips:
            try:
                return await self._inner.connect_tcp(ip, port, timeout=timeout, local_address=local_address,
                                                     socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                last = e
        raise last  # type: ignore[misc]

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("unix sockets are not allowed")

    async def sleep(self, seconds):
        await self._inner.sleep(seconds)


log = logging.getLogger("domain-recon.pin")


class PinUnavailable(RuntimeError):
    """A DNS-pinelés nem biztosítható (a httpx/httpcore belseje megváltozott): a pinelt kérések tiltva vannak."""


_BROKEN: str | None = None      # az indulási önteszt hibaüzenete; ha be van állítva, minden pinelt kliens kérése tiltott


def _install(transport) -> None:
    """A PinnedBackend beültetése a httpcore pool privát attribútumába – csak ha az attribútum tényleg létezik és a beültetés
    megtapadt. Különben a setattr csendben egy új, hatástalan attribútumot hozna létre és a kliens pinelés nélkül menne."""
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise PinUnavailable("httpx/httpcore internals changed: transport._pool._network_backend is missing")
    pool._network_backend = PinnedBackend(_DENY)
    if not isinstance(pool._network_backend, PinnedBackend):
        raise PinUnavailable("httpx/httpcore internals changed: the pinned backend did not stick")


def _DENY(ip):  # noqa: N802 – ideiglenes, a pinned_client felülírja
    return False


def pinned_client(allow, *, verify=True, limits=None, **kw) -> httpx.AsyncClient:
    """httpx.AsyncClient, amely csak `allow(ip)`-t teljesítő címekre kapcsolódik, a feloldott IP-hez kötve.
    Környezeti proxy nincs (trust_env=False): a proxy megkerülné a kötést. Ha a pinelés nem biztosítható
    (`PinUnavailable`), nincs kliens: a pinelt kérések hangosan hibára futnak, nem mennek pinelés nélkül."""
    if _BROKEN:
        raise PinUnavailable(_BROKEN)
    tk = {"verify": verify, "trust_env": False}
    if limits is not None:
        tk["limits"] = limits
    transport = httpx.AsyncHTTPTransport(**tk)
    try:
        _install(transport)
    except PinUnavailable as e:
        _fail(str(e))
        raise
    transport._pool._network_backend._allow = allow
    if limits is not None:
        kw["limits"] = limits
    return httpx.AsyncClient(transport=transport, trust_env=False, **kw)


def _fail(msg: str) -> None:
    global _BROKEN
    _BROKEN = f"DNS pinning self-test failed, pinned requests are disabled: {msg}"
    log.error(_BROKEN)


async def selftest() -> bool:
    """Indulási önteszt: a pinelt kliens tényleg a PinnedBackenden át kapcsolódik. Egy loopback szerverhez (1) a mindent tiltó
    `allow` blokkol (nincs kapcsolat), (2) a csak 127.0.0.1-et engedő `allow` átenged, és az `allow` tényleg meg lett hívva.
    Hiba esetén a pinelt kérések tiltva maradnak (`pinned_client` kivételt dob), hangos naplóval. -> sikerült-e."""
    global _BROKEN
    _BROKEN = None
    hits = {"n": 0}

    async def handle(r, w):
        hits["n"] += 1
        try:
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await w.drain()
        finally:
            w.close()

    srv = None
    try:
        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}/"   # IP-literál: nem függ a feloldótól
        seen: list[str] = []

        def deny(ip):
            seen.append(ip)
            return False

        def only_loopback(ip):
            seen.append(ip)
            return ip == "127.0.0.1"
        async with pinned_client(deny, timeout=3) as c:
            try:
                await c.get(url)
                _fail("a deny-all client still reached the server")
                return False
            except httpx.HTTPError:
                pass
        if hits["n"] or not seen:
            _fail("the allow() callback was not consulted")
            return False
        async with pinned_client(only_loopback, timeout=3) as c:
            r = await c.get(url)
        if r.status_code != 200 or hits["n"] != 1:
            _fail("an allowed address was not reachable through the pinned client")
            return False
        return True
    except PinUnavailable:
        return False
    except Exception as e:  # noqa: BLE001
        _fail(f"{e.__class__.__name__}: {e}")
        return False
    finally:
        if srv is not None:
            srv.close()
