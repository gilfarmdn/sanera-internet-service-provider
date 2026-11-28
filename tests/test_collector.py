"""Kolektor diuji dengan router tiruan dan penyimpanan di memori."""

import uuid

from app.connect.collector import Collector
from app.connect.routeros import RouterAuthError, RouterError


class FakeStore:
    def __init__(self, targets):
        self._targets = targets
        self.saved, self.failed = [], []

    def targets(self):
        return self._targets

    def save_poll(self, t, ts, resource, health, identity, interfaces):
        self.saved.append((t["device_id"], resource, health, identity, interfaces))

    def mark_failed(self, t, status, error):
        self.failed.append((t["device_id"], status, error))


ROUTERS = {
    "10.8.0.2": {
        ("system", "resource"): [{"cpu-load": 12, "free-memory": 500, "total-memory": 1000,
                                  "uptime": "2h", "version": "7.16", "board-name": "hEX"}],
        ("system", "health"): [{"name": "temperature", "value": "40"}],
        ("system", "identity"): [{"name": "POP-Utara"}],
        ("interface",): [{"name": "ether1", "rx-byte": 10, "tx-byte": 20, "running": True}],
    },
    "10.8.0.3": {  # CHR: tidak ada sensor health
        ("system", "resource"): [{"cpu-load": 1, "uptime": "5m", "version": "7.16", "board-name": "CHR"}],
        ("system", "identity"): [{"name": "Lab"}],
        ("interface",): [],
    },
}


class FakeClient:
    def __init__(self, target, timeout):
        self.t = target

    def __enter__(self):
        if self.t.host == "10.8.0.9":
            raise RouterError("timed out")
        if self.t.password != "benar":
            raise RouterAuthError("invalid user name or password")
        return self

    def __exit__(self, *a):
        pass

    def read(self, *path):
        data = ROUTERS[self.t.host]
        if path not in data:
            raise RouterError("no such command")
        return data[path]


def target(host, pw="benar"):
    return {"device_id": uuid.uuid4(), "tenant_id": uuid.uuid4(), "host": host, "api_port": 8728,
            "username": "sanera-ro", "password_enc": pw}


def test_poll_all_outcomes():
    ok_hex, ok_chr = target("10.8.0.2"), target("10.8.0.3")
    bad_pw, down = target("10.8.0.2", pw="salah"), target("10.8.0.9")
    store = FakeStore([ok_hex, ok_chr, bad_pw, down])
    c = Collector(store, workers=4, client_factory=FakeClient, decrypt=lambda s: s)

    assert c.run_once() == {"ok": 2, "failed": 2}

    saved = {d: (res, health, ident, ifs) for d, res, health, ident, ifs in store.saved}
    res, health, ident, ifs = saved[ok_hex["device_id"]]
    assert res["cpu_load"] == 12 and health["temperature_c"] == 40.0 and ident == "POP-Utara"
    assert ifs[0]["name"] == "ether1" and ifs[0]["rx_bps"] is None
    assert saved[ok_chr["device_id"]][1] == {"temperature_c": None, "voltage_v": None}

    failed = {d: s for d, s, _ in store.failed}
    assert failed == {bad_pw["device_id"]: "auth_failed", down["device_id"]: "unreachable"}


def test_second_poll_computes_rate():
    t = target("10.8.0.2")
    store = FakeStore([t])
    c = Collector(store, client_factory=FakeClient, decrypt=lambda s: s)
    c.run_once()
    ROUTERS["10.8.0.2"][("interface",)] = [{"name": "ether1", "rx-byte": 10 + 6000, "tx-byte": 20, "running": True}]
    c.run_once()
    assert store.saved[-1][4][0]["rx_bps"] is not None and store.saved[-1][4][0]["rx_bps"] > 0


def test_undecryptable_credentials_marked():
    from app.core.crypto import InvalidToken

    def bad_decrypt(_):
        raise InvalidToken()

    store = FakeStore([target("10.8.0.2")])
    Collector(store, client_factory=FakeClient, decrypt=bad_decrypt).run_once()
    assert store.failed[0][1] == "auth_failed"
