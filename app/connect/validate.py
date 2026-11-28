"""Validasi alamat router. Kolektor menyambung dari server Sanera, jadi alamat yang
didaftarkan user dibatasi ke jaringan VPN/privat. Ini mencegah fitur 'tambah router'
disalahgunakan untuk memindai host di internet atau layanan internal server (SSRF)."""

from __future__ import annotations

import ipaddress

BLOCKED_PORTS = {22, 25, 80, 443, 5432, 6379, 8000}


def check_router_address(host: str, port: int, allowed_networks) -> str:
    """Mengembalikan IP yang sudah dinormalisasi, atau melempar ValueError berbahasa Indonesia."""
    try:
        ip = ipaddress.ip_address(host.strip())
    except ValueError:
        raise ValueError("Host harus berupa alamat IP (misalnya IP router di terowongan VPN)")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise ValueError("Alamat IP ini tidak boleh dipakai")
    if not any(ip in net for net in allowed_networks):
        raise ValueError("IP router harus berada di jaringan VPN yang diizinkan (ALLOWED_ROUTER_NETWORKS)")
    if port in BLOCKED_PORTS:
        raise ValueError(f"Port {port} bukan port API RouterOS")
    return str(ip)
