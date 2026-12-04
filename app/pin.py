"""IP-hoz kötött (DNS-rebinding-álló) httpx kliens az aktív próbákhoz.

A hostnevet a kapcsolódás pillanatában oldjuk fel, csak az engedélyezett (nyilvános) címeket tartjuk meg,
és pontosan ezek egyikére kapcsolódunk. A Host-fejléc és a TLS SNI/tanúsítvány-ellenőrzés a hostnévre marad
(httpcore a kapcsolat-URL hostnevével indítja a TLS-t), így nincs ellenőrzés–használat közti rés.
Az IPv4-mapped IPv6 cím (::ffff:a.b.c.d) a beágyazott IPv4-ként számít.
"""
from __future__ import annotations

import asyncio
import ipaddress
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


def pinned_client(allow, *, verify=True, limits=None, **kw) -> httpx.AsyncClient:
    """httpx.AsyncClient, amely csak `allow(ip)`-t teljesítő címekre kapcsolódik, a feloldott IP-hez kötve.
    Környezeti proxy nincs (trust_env=False): a proxy megkerülné a kötést."""
    tk = {"verify": verify, "trust_env": False}
    if limits is not None:
        tk["limits"] = limits
    transport = httpx.AsyncHTTPTransport(**tk)
    transport._pool._network_backend = PinnedBackend(allow)   # httpcore AsyncConnectionPool: kapcsolat-létrehozás
    if limits is not None:
        kw["limits"] = limits
    return httpx.AsyncClient(transport=transport, trust_env=False, **kw)
