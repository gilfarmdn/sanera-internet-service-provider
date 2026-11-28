from datetime import datetime, timedelta, timezone

from app.connect.parse import Counter, interface_rows, parse_health, parse_resource, parse_uptime

T0 = datetime(2026, 11, 27, tzinfo=timezone.utc)


def test_uptime_formats():
    assert parse_uptime("1w2d3h4m5s") == 604800 + 2 * 86400 + 3 * 3600 + 4 * 60 + 5
    assert parse_uptime("5m") == 300
    assert parse_uptime("2d03:04:05") == 2 * 86400 + 3 * 3600 + 4 * 60 + 5
    assert parse_uptime("garbage") is None
    assert parse_uptime(None) is None


def test_resource_strings_and_ints():
    r = parse_resource({"cpu-load": "7", "free-memory": 900, "total-memory": "1048576",
                        "uptime": "1h", "version": "7.16.1 (stable)", "board-name": "CHR"})
    assert r == {"cpu_load": 7, "free_memory": 900, "total_memory": 1048576, "uptime_s": 3600,
                 "version": "7.16.1 (stable)", "board_name": "CHR"}


def test_health_v7_rows():
    rows = [{"name": "voltage", "value": "24.1", "type": "V"},
            {"name": "temperature", "value": "41", "type": "C"}]
    assert parse_health(rows) == {"temperature_c": 41.0, "voltage_v": 24.1}


def test_health_v6_single_row():
    assert parse_health([{"voltage": "23.9", "temperature": "38"}]) == {"temperature_c": 38.0, "voltage_v": 23.9}


def test_health_empty():
    assert parse_health([]) == {"temperature_c": None, "voltage_v": None}


def test_interface_rates_and_reset():
    rows0 = [{"name": "ether1", "rx-byte": 1000, "tx-byte": 2000, "running": True, "disabled": False},
             {"name": "ether9", "rx-byte": 0, "tx-byte": 0, "disabled": True}]
    out0, prev = interface_rows(rows0, T0, {})
    assert [r["name"] for r in out0] == ["ether1"]          # interface nonaktif dilewati
    assert out0[0]["rx_bps"] is None                          # polling pertama: belum ada rate

    rows1 = [{"name": "ether1", "rx-byte": 1000 + 750_000, "tx-byte": 2000 + 75_000, "running": "true"}]
    out1, prev = interface_rows(rows1, T0 + timedelta(seconds=60), prev)
    assert out1[0]["rx_bps"] == 100_000                       # 750 kB * 8 / 60 s
    assert out1[0]["tx_bps"] == 10_000
    assert out1[0]["running"] is True

    rows2 = [{"name": "ether1", "rx-byte": 10, "tx-byte": 10, "running": False}]  # router reboot
    out2, _ = interface_rows(rows2, T0 + timedelta(seconds=120), prev)
    assert out2[0]["rx_bps"] is None and out2[0]["running"] is False


def test_prev_is_keyed_by_name():
    _, prev = interface_rows([{"name": "a", "rx-byte": 1, "tx-byte": 1}], T0, {})
    assert prev == {"a": Counter(T0, 1, 1)}
