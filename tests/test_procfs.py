"""Unit tests for the real /proc parsing layer."""

from __future__ import annotations

import pytest
from sentinel.collector import procfs
from sentinel.errors import ProcParseError

from tests.support import (
    CONTAINER_HEX,
    add_process,
    hex_endpoint,
    write_net_tcp,
)


def test_decode_ipv4_little_endian() -> None:
    assert procfs.decode_proc_ipv4("0100007F") == "127.0.0.1"
    assert procfs.decode_proc_ipv4("0A00A8C0") == "192.168.0.10"
    assert procfs.decode_proc_ipv4("08080808") == "8.8.8.8"


def test_decode_ipv4_rejects_malformed_values() -> None:
    with pytest.raises(ProcParseError):
        procfs.decode_proc_ipv4("0100007")
    with pytest.raises(ProcParseError):
        procfs.decode_proc_ipv4("GGGGGGGG")


@pytest.mark.parametrize("ip", ["::1", "fe80::1", "2001:db8::5", "::ffff:127.0.0.1"])
def test_decode_ipv6_kernel_word_order(ip: str) -> None:
    assert procfs.decode_proc_ipv6(hex_endpoint(ip, 443, "tcp6").split(":")[0]) == ip


def test_decode_ipv6_rejects_short_values() -> None:
    with pytest.raises(ProcParseError):
        procfs.decode_proc_ipv6("0000")


def test_decode_endpoint_reads_hex_port() -> None:
    assert procfs.decode_endpoint("0100007F:1F90") == ("127.0.0.1", 8080)
    with pytest.raises(ProcParseError):
        procfs.decode_endpoint("0100007F")


def test_parse_net_tcp_decodes_rows(tmp_path) -> None:
    table = "\n".join(
        [
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345",
            "   1: 0A00A8C0:01BB 08080808:115C 01 00000000:00000000 00:00000000 00000000  1000        0 23456",
        ]
    )
    entries = procfs.parse_net_tcp(table)
    assert len(entries) == 2
    listening, established = entries
    assert (listening.local_ip, listening.local_port) == ("127.0.0.1", 8080)
    assert listening.state == "LISTEN"
    assert listening.inode == 12345
    assert (established.remote_ip, established.remote_port) == ("8.8.8.8", 4444)
    assert established.state == "ESTABLISHED"
    assert established.uid == 1000
    assert established.is_connectable()


def test_parse_net_tcp_skips_malformed_rows() -> None:
    table = "\n".join(
        [
            "garbage header",
            "   0: broken row",
            "   1: 0100007F:1F90 00000000:0000 0A 0:0 00:0 0 0 0 99",
        ]
    )
    entries = procfs.parse_net_tcp(table)
    assert [entry.inode for entry in entries] == [99]


def test_parse_net_tcp6_round_trip(tmp_path) -> None:
    write_net_tcp(
        tmp_path,
        [
            (
                hex_endpoint("::1", 5432, "tcp6"),
                hex_endpoint("2001:db8::5", 443, "tcp6"),
                "01",
                0,
                4242,
            )
        ],
        family="tcp6",
    )
    entries = procfs.read_net_tcp(tmp_path, "tcp6")
    assert entries[0].remote_ip == "2001:db8::5"
    assert entries[0].remote_port == 443
    assert entries[0].family == "tcp6"


def test_read_net_tcp_missing_file_raises(tmp_path) -> None:
    with pytest.raises(ProcParseError):
        procfs.read_net_tcp(tmp_path, "tcp")


def test_parse_proc_stat_handles_spaces_and_parentheses() -> None:
    stat = procfs.parse_proc_stat("1234 (my worker (v2)) S 1 1234 1234 0 -1 4194304\n")
    assert stat.pid == 1234
    assert stat.comm == "my worker (v2)"
    assert stat.state == "S"
    assert stat.ppid == 1


def test_parse_proc_stat_rejects_malformed_lines() -> None:
    with pytest.raises(ProcParseError):
        procfs.parse_proc_stat("not a stat line")
    with pytest.raises(ProcParseError):
        procfs.parse_proc_stat("12 (broken) S not-a-pid")


def test_read_status_uid(tmp_path) -> None:
    add_process(tmp_path, 7, "worker", uid=65534)
    assert procfs.read_status_uid(tmp_path, 7) == 65534
    (tmp_path / "7" / "status").write_text("Name:\tworker\n")
    with pytest.raises(ProcParseError):
        procfs.read_status_uid(tmp_path, 7)


def test_read_cmdline_is_nul_separated(tmp_path) -> None:
    add_process(tmp_path, 8, "python", argv=["python", "-m", "http.server", "8000"])
    assert procfs.read_cmdline(tmp_path, 8) == ["python", "-m", "http.server", "8000"]
    assert procfs.read_cmdline(tmp_path, 999) == []
    (tmp_path / "8" / "cmdline").write_bytes(b"")
    assert procfs.read_cmdline(tmp_path, 8) == []


def test_read_cgroup_and_container_id(tmp_path) -> None:
    add_process(tmp_path, 9, "app", cgroup="/system.slice/docker-" + CONTAINER_HEX + ".scope")
    cgroup = procfs.read_cgroup(tmp_path, 9)
    assert cgroup is not None
    assert procfs.parse_container_id(cgroup) == CONTAINER_HEX
    assert procfs.read_container_id(tmp_path, 9) == CONTAINER_HEX


def test_parse_container_id_supports_kubernetes_and_containerd() -> None:
    pod = "/kubepods/burstable/pod3f1c2a44-0e53-4b18-9a1f-3a5d2e0f6b11/" + CONTAINER_HEX
    assert procfs.parse_container_id(pod) == CONTAINER_HEX
    containerd = "/system.slice/cri-containerd-" + CONTAINER_HEX + ".scope"
    assert procfs.parse_container_id(containerd) == CONTAINER_HEX
    assert procfs.parse_container_id("/user.slice/user-1000.slice/session-3.scope") is None
    assert procfs.parse_container_id(None) is None


def test_fd_links_and_socket_inodes(tmp_path) -> None:
    add_process(
        tmp_path,
        10,
        "svc",
        fds={3: "socket:[9001]", 4: "/etc/shadow", 5: "pipe:[12]"},
    )
    links = procfs.read_fd_links(tmp_path, 10)
    assert links[3] == "socket:[9001]"
    assert links[4] == "/etc/shadow"
    assert procfs.fd_socket_inodes(links) == {3: 9001}


def test_list_pids_filters_non_numeric_entries(tmp_path) -> None:
    add_process(tmp_path, 21, "a")
    add_process(tmp_path, 22, "b")
    (tmp_path / "net").mkdir()
    (tmp_path / "self").mkdir()
    assert procfs.list_pids(tmp_path) == [21, 22]
    with pytest.raises(ProcParseError):
        procfs.list_pids(tmp_path / "missing")


def test_read_exe_handles_missing_links(tmp_path) -> None:
    add_process(tmp_path, 11, "nginx", exe="/usr/sbin/nginx")
    assert procfs.read_exe(tmp_path, 11) == "/usr/sbin/nginx"
    assert procfs.read_exe(tmp_path, 12) is None


def test_read_connections_merges_families(tmp_path) -> None:
    write_net_tcp(
        tmp_path,
        [(hex_endpoint("127.0.0.1", 1000), hex_endpoint("8.8.8.8", 53), "01", 0, 1)],
    )
    write_net_tcp(
        tmp_path,
        [(hex_endpoint("::1", 2000, "tcp6"), hex_endpoint("::1", 53, "tcp6"), "01", 0, 2)],
        family="tcp6",
    )
    connections = procfs.read_connections(tmp_path)
    assert connections[1].remote_ip == "8.8.8.8"
    assert connections[2].remote_port == 53
    assert connections[1].as_dict()["inode"] == 1
