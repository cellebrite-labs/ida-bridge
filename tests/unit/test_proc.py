"""Unit tests for process lifecycle primitives."""

import os
import socket
import subprocess
import sys
import time

import pytest

from ida_bridge.proc import (
    detached_popen_kwargs,
    is_pid_alive,
    is_pid_in_tree,
    listening_pid,
    parse_netstat_listening_pid,
    terminate_pid,
    wait_for_exit,
)


class TestIsPidAlive:
    @pytest.mark.skipif(sys.platform == "win32", reason="Windows does not keep POSIX zombies")
    def test_returns_false_for_zombie_child(self) -> None:
        """is_pid_alive must detect zombie (exited but un-reaped) children."""
        child = subprocess.Popen([sys.executable, "-c", ""])
        # Let child exit; don't call child.wait() so it remains a zombie.
        time.sleep(0.2)

        try:
            os.kill(child.pid, 0)
        except ProcessLookupError:
            pytest.skip("child already reaped")

        assert not is_pid_alive(child.pid)

    def test_returns_false_for_nonexistent_pid(self) -> None:
        assert not is_pid_alive(2_000_000_000)

    def test_returns_false_for_non_positive_pid(self) -> None:
        assert not is_pid_alive(0)
        assert not is_pid_alive(-1)

    def test_returns_true_for_own_process(self) -> None:
        assert is_pid_alive(os.getpid())

    @pytest.mark.skipif(sys.platform != "win32", reason="OpenProcess access check is Windows-only")
    def test_access_denied_counts_as_alive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A process this token cannot open is not dead: callers prune logs and skip kills on False."""
        import ctypes

        from ida_bridge import proc

        def denied(_access: int, _inherit: bool, _pid: int) -> int:
            ctypes.set_last_error(5)  # ERROR_ACCESS_DENIED
            return 0

        monkeypatch.setattr(proc._kernel32, "OpenProcess", denied)
        assert proc.is_pid_alive(os.getpid())

    def test_probe_does_not_kill_live_process(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            assert is_pid_alive(child.pid)
            assert child.poll() is None
        finally:
            child.kill()
            child.wait()


class TestWaitForExit:
    def test_returns_true_when_process_exits(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.1)"])
        assert wait_for_exit(child.pid, timeout_s=5.0)
        child.wait()

    def test_returns_false_on_timeout(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        try:
            assert not wait_for_exit(child.pid, timeout_s=0.2)
        finally:
            child.kill()
            child.wait()


class TestTerminatePid:
    def test_already_dead(self) -> None:
        assert terminate_pid(2_000_000_000) == "already_dead"

    def test_terminates_live_process(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            method = terminate_pid(child.pid, timeout_s=5.0)
            if sys.platform == "win32":
                assert method == "sigkill"
            else:
                assert method == "sigterm"
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()


class TestParseNetstatListeningPid:
    _SAMPLE = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       888
  TCP    127.0.0.1:8765         0.0.0.0:0              LISTENING       4321
  TCP    127.0.0.1:18765        0.0.0.0:0              LISTENING       99
  TCP    [::]:8765              [::]:0                 LISTENING       4321
  TCP    127.0.0.1:8765         127.0.0.1:50000        ESTABLISHED     7
"""

    def test_matches_exact_port(self) -> None:
        assert parse_netstat_listening_pid(self._SAMPLE, 8765) == 4321

    def test_does_not_match_suffix_port(self) -> None:
        assert parse_netstat_listening_pid(self._SAMPLE, 765) is None

    def test_missing_port(self) -> None:
        assert parse_netstat_listening_pid(self._SAMPLE, 9) is None


class TestListeningPid:
    def test_finds_this_process(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            assert listening_pid(port) == os.getpid()
        finally:
            srv.close()

    @pytest.mark.skipif(not socket.has_ipv6, reason="no IPv6 support")
    def test_finds_an_ipv6_listener(self) -> None:
        """A v6-only listener is in a separate table on Linux (/proc/net/tcp6)."""
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.bind(("::1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            assert listening_pid(port) == os.getpid()
        finally:
            srv.close()

    def test_returns_none_when_nothing_listens(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.close()
        assert listening_pid(port) is None


class TestIsPidInTree:
    def test_self_is_in_tree(self) -> None:
        pid = os.getpid()
        assert is_pid_in_tree(pid, pid)

    def test_unrelated_pid_not_in_tree(self) -> None:
        assert not is_pid_in_tree(os.getpid(), 2_000_000_000)

    @pytest.mark.skipif(sys.platform != "win32", reason="process-tree walk is Windows-only")
    def test_windows_child_is_in_tree(self) -> None:
        # Spawn a child that outlives a short parent check window.
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            assert is_pid_in_tree(os.getpid(), child.pid)
        finally:
            child.kill()
            child.wait()

    @pytest.mark.skipif(sys.platform == "win32", reason="non-Windows is equality-only")
    def test_posix_is_equality_only(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            assert not is_pid_in_tree(os.getpid(), child.pid)
        finally:
            child.kill()
            child.wait()


class TestDetachedPopenKwargs:
    def test_detaches_stdin(self) -> None:
        kwargs = detached_popen_kwargs()
        assert kwargs["stdin"] == subprocess.DEVNULL

        code = (
            "import os, sys\n"
            "assert sys.stdin.read() == ''\n"
            "if sys.platform != 'win32':\n"
            "    s0, sn = os.fstat(0), os.stat(os.devnull)\n"
            "    assert (s0.st_dev, s0.st_ino) == (sn.st_dev, sn.st_ino)\n"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **kwargs,
        )
        out, err = child.communicate(timeout=10)
        assert child.returncode == 0, f"stdout={out!r} stderr={err!r}"
