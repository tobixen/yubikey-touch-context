"""Unit tests for the yubikey-gpg-notify plugin.

These cover the pure parsing / context-resolution logic.  The socket loop and
notify-send invocation are intentionally thin and exercised manually.
"""

import logging
import os
import socket
import subprocess
import sys
import threading

import pytest

import yubikey_gpg_notify as m


# --- ss users-field extraction -------------------------------------------

def test_extract_ss_pid():
    assert m.extract_ss_pid('users:(("git",pid=600,fd=5))') == 600
    assert m.extract_ss_pid('users:(("gpg-agent",pid=42,fd=10),("x",pid=7,fd=1))') == 42


def test_extract_ss_pid_missing():
    assert m.extract_ss_pid("") == 0
    assert m.extract_ss_pid("users:no-pid-here") == 0


def test_extract_ss_name():
    assert m.extract_ss_name('users:(("git",pid=600,fd=5))') == "git"
    assert m.extract_ss_name('users:(("gpg-agent",pid=42,fd=10))') == "gpg-agent"


def test_extract_ss_name_missing():
    assert m.extract_ss_name("") == ""
    assert m.extract_ss_name("garbage") == ""


# --- ss line / output parsing ---------------------------------------------

def test_parse_ss_line_with_path_and_users():
    line = (
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 111 * 112 '
        'users:(("gpg-agent",pid=500,fd=10))'
    )
    sock = m.parse_ss_line(line)
    assert sock is not None
    assert sock.state == "ESTAB"
    assert sock.local_addr == "/run/user/1000/gnupg/S.gpg-agent"
    assert sock.local_ino == 111
    assert sock.peer_ino == 112
    assert sock.pid == 500
    assert sock.proc_name == "gpg-agent"


def test_parse_ss_line_with_a_space_in_the_process_name():
    line = 'u_str ESTAB 0 0 * 112 * 111 users:(("tmux: server",pid=600,fd=5))'
    sock = m.parse_ss_line(line)
    assert (sock.proc_name, sock.pid) == ("tmux: server", 600)


def test_parse_ss_line_star_addr_becomes_empty():
    line = 'u_str ESTAB 0 0 * 112 * 111 users:(("git",pid=600,fd=5))'
    sock = m.parse_ss_line(line)
    assert sock is not None
    assert sock.local_addr == ""
    assert sock.local_ino == 112
    assert sock.peer_ino == 111
    assert sock.pid == 600


def test_parse_ss_line_rejects_short_and_zero_inode():
    assert m.parse_ss_line("u_str ESTAB 0 0 *") is None
    assert m.parse_ss_line("") is None
    # local inode 0 is meaningless and must be dropped
    assert m.parse_ss_line("u_str LISTEN 0 0 /x 0 * 0") is None


def test_parse_ss_output_skips_garbage_lines():
    text = (
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        "this is not a socket line\n"
        '\n'
        'u_str ESTAB 0 0 * 112 * 111 users:(("git",pid=600,fd=5))\n'
    )
    socks = m.parse_ss_output(text)
    assert len(socks) == 2
    assert {s.local_ino for s in socks} == {111, 112}


# --- find_gpg_context ------------------------------------------------------

def _cmdline_lookup(table):
    return lambda pid: table.get(pid, "")


def test_find_gpg_context_resolves_caller():
    socks = m.parse_ss_output(
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        'u_str ESTAB 0 0 * 112 * 111 users:(("git",pid=600,fd=5))\n'
    )
    agent_paths = {"/run/user/1000/gnupg/S.gpg-agent"}
    result = m.find_gpg_context(
        socks, agent_paths, read_cmdline=_cmdline_lookup({600: "git commit -S -m wip"})
    )
    assert result == ["git commit -S -m wip"]


def test_find_gpg_context_excludes_background_daemons():
    # scdaemon is permanently connected to gpg-agent and must be filtered out.
    socks = m.parse_ss_output(
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        'u_str ESTAB 0 0 * 112 * 111 users:(("scdaemon",pid=700,fd=5))\n'
    )
    agent_paths = {"/run/user/1000/gnupg/S.gpg-agent"}
    result = m.find_gpg_context(
        socks, agent_paths, read_cmdline=_cmdline_lookup({700: "scdaemon --multi-server"})
    )
    assert result == []


def test_find_gpg_context_excludes_detector_by_cmdline_basename():
    # ss reports the truncated `comm` ("yubikey-touch-d"), which does NOT match
    # the exclusion list, so exclusion must fall through to the cmdline basename.
    socks = m.parse_ss_output(
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        'u_str ESTAB 0 0 * 112 * 111 users:(("yubikey-touch-d",pid=800,fd=5))\n'
    )
    agent_paths = {"/run/user/1000/gnupg/S.gpg-agent"}
    result = m.find_gpg_context(
        socks, agent_paths,
        read_cmdline=_cmdline_lookup({800: "/home/me/.local/bin/yubikey-touch-detector"}),
    )
    assert result == []


def test_find_gpg_context_dedups_pid_across_sockets():
    socks = m.parse_ss_output(
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        'u_str ESTAB 0 0 /run/user/1000/gnupg/S.gpg-agent 113 * 114 users:(("gpg-agent",pid=500,fd=11))\n'
        'u_str ESTAB 0 0 * 112 * 111 users:(("ssh",pid=600,fd=5))\n'
        'u_str ESTAB 0 0 * 114 * 113 users:(("ssh",pid=600,fd=6))\n'
    )
    agent_paths = {"/run/user/1000/gnupg/S.gpg-agent"}
    result = m.find_gpg_context(
        socks, agent_paths, read_cmdline=_cmdline_lookup({600: "ssh myhost"})
    )
    assert result == ["ssh myhost"]


def _one_client(state="ESTAB", name="git"):
    return m.parse_ss_output(
        f'u_str {state} 0 0 /agent 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        f'u_str ESTAB 0 0 * 112 * 111 users:(("{name}",pid=600,fd=5))\n'
    )


def test_find_gpg_context_only_counts_established_connections():
    read = _cmdline_lookup({600: "git commit"})
    assert m.find_gpg_context(_one_client(), {"/agent"}, read) == ["git commit"]
    assert m.find_gpg_context(_one_client("LISTEN"), {"/agent"}, read) == []


def test_find_gpg_context_excludes_a_daemon_by_process_name():
    read = _cmdline_lookup({600: "/opt/wrapper --multi-server"})
    assert m.find_gpg_context(_one_client(name="scdaemon"), {"/agent"}, read) == []


def test_find_gpg_context_skips_blank_and_vanished_callers():
    assert m.find_gpg_context(_one_client(), {"/agent"}, lambda pid: " ") == []
    # The process exits between the check and the description.
    assert m.find_gpg_context(
        _one_client(), {"/agent"}, lambda pid: "git", describe=lambda pid: "") == []


def test_find_gpg_context_empty_when_no_agent_paths():
    socks = m.parse_ss_output(
        'u_str ESTAB 0 0 * 112 * 111 users:(("git",pid=600,fd=5))\n'
    )
    assert m.find_gpg_context(socks, set(), read_cmdline=_cmdline_lookup({600: "git"})) == []


# --- who started it --------------------------------------------------------

def _proc(table):
    """read_cmdline and read_ppid for {pid: (ppid, cmdline)}."""
    return {
        "read_cmdline": lambda pid: table.get(pid, (0, ""))[1],
        "read_ppid": lambda pid: table.get(pid, (0, ""))[0],
    }


def test_ancestry_names_what_started_gpg_up_to_the_shell():
    procs = _proc({
        600: (500, "gpg --status-fd=2 -bsau KEY"),
        500: (400, "git commit -S -m wip"),
        400: (300, "/bin/bash"),
        300: (1, "foot"),
    })
    assert m.describe_caller(600, **procs) == (
        "gpg --status-fd=2 -bsau KEY\nstarted by: git commit -S -m wip"
    )


def test_ancestry_keeps_a_script_but_stops_at_a_login_shell():
    procs = _proc({
        600: (500, "ssh host"),
        500: (400, "bash ./deploy.sh"),
        400: (300, "-bash"),
        300: (1, "sshd"),
    })
    assert m.describe_caller(600, **procs) == (
        "ssh host\nstarted by: bash ./deploy.sh"
    )


def test_ancestry_of_a_service_or_a_vanished_parent():
    assert m.describe_caller(600, **_proc({
        600: (500, "ssh host"), 500: (1, "/usr/lib/systemd/systemd --user"),
    })) == "ssh host"
    assert m.describe_caller(600, **_proc({600: (500, "ssh host")})) == "ssh host"


def test_a_command_line_with_line_breaks_stays_on_one_line():
    procs = _proc({600: (1, "sh -c echo a\n\n  gpg -s")})
    assert m.describe_caller(600, **procs) == "sh -c echo a gpg -s"


def test_a_long_command_line_is_cut():
    procs = _proc({600: (1, "gpg " + "x" * 1000)})
    text = m.describe_caller(600, **procs)
    assert len(text) == m.MAX_CMDLINE and text.endswith("…")


def test_at_most_three_ancestors_are_shown():
    procs = _proc({pid: (pid - 1, f"cmd{pid}") for pid in range(90, 101)})
    assert m.describe_caller(100, **procs).splitlines() == [
        "cmd100", "started by: cmd99", "started by: cmd98", "started by: cmd97",
    ]


@pytest.mark.parametrize("shell", [
    "/bin/bash", "-zsh", "bash --init-file /usr/share/code/x.sh", "bash -O extglob",
    "zsh -o vi", "bash --rcfile=x -i", "nu", "/usr/bin/xonsh --login",
])
def test_interactive_shells_end_the_ancestry(shell):
    procs = _proc({600: (500, "ssh host"), 500: (400, shell), 400: (1, "foot")})
    assert m.describe_caller(600, **procs) == "ssh host"


@pytest.mark.parametrize("command", ["bash -c 'gpg -s x'", "bash -e ./x.sh", "sh x.sh"])
def test_shells_running_something_are_shown(command):
    procs = _proc({600: (500, "gpg -s x"), 500: (1, command)})
    assert m.describe_caller(600, **procs) == f"gpg -s x\nstarted by: {command}"


def test_a_blank_parent_ends_the_ancestry():
    procs = _proc({600: (500, "ssh host"), 500: (400, " "), 400: (1, "foot")})
    assert m.describe_caller(600, **procs) == "ssh host"


def test_read_proc_cmdline_of_a_real_process():
    child = subprocess.Popen(
        [sys.executable, "-c", "input()", "two  words", ""], stdin=subprocess.PIPE)
    try:
        assert m.read_proc_cmdline(child.pid) == f"{sys.executable} -c input() two words"
    finally:
        child.communicate(b"\n")
    assert m.read_proc_cmdline(child.pid) == ""


def test_resolve_gpg_context_says_what_started_the_caller(monkeypatch):
    path = "/run/user/1000/gnupg/S.gpg-agent"
    monkeypatch.setattr(m, "run_ss", lambda: (
        f'u_str ESTAB 0 0 {path} 111 * 112 users:(("gpg-agent",pid=500,fd=10))\n'
        'u_str ESTAB 0 0 * 112 * 111 users:(("gpg",pid=600,fd=5))\n'
    ))
    monkeypatch.setattr(m, "gpg_agent_socket_paths", lambda: {path})
    monkeypatch.setattr(
        m, "find_gpg_context",
        lambda socks, paths, describe, find=m.find_gpg_context: find(
            socks, paths, read_cmdline=lambda pid: "gpg -s", describe=describe),
    )
    monkeypatch.setattr(m, "describe_caller", lambda pid: f"described {pid}")
    assert m.resolve_gpg_context() == "described 600"


def test_read_ppid_of_this_process():
    assert m.read_ppid(os.getpid()) == os.getppid()
    assert m.read_ppid(0) == 0


# --- wire-protocol message framing ----------------------------------------

def test_split_messages_exact_chunks():
    msgs, rest = m.split_messages(b"GPG_1GPG_0")
    assert msgs == ["GPG_1", "GPG_0"]
    assert rest == b""


def test_split_messages_keeps_partial_remainder():
    msgs, rest = m.split_messages(b"GPG_1GP")
    assert msgs == ["GPG_1"]
    assert rest == b"GP"


def test_split_messages_empty():
    assert m.split_messages(b"") == ([], b"")


# --- Notifier state machine -----------------------------------------------

class _FakeSend:
    def __init__(self):
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        return "42"  # pretend notify-send returned this id


def test_notifier_shows_context_then_replaces_with_banner():
    send = _FakeSend()
    n = m.Notifier(send=send)

    n.touch_started("git commit -S")
    n.touch_finished()

    assert len(send.calls) == 2
    start, end = send.calls
    # First notification: persistent (expire 0), carries the context as body.
    assert "YubiKey is waiting for a touch" in start
    assert "git commit -S" in start
    assert start[start.index("-t") + 1] == "0"
    # Second: the post-touch banner with a finite expiry, reusing the id (-r 42).
    assert "YubiKey was in use" in end
    assert end[end.index("-r") + 1] == "42"
    assert end[end.index("-t") + 1] == str(m.POST_TOUCH_MS)


def test_notifier_escapes_markup_in_the_command_line():
    send = _FakeSend()
    m.Notifier(send=send).touch_started("git commit -m 'a <b> & c'")
    assert send.calls[0][-1] == "git commit -m 'a &lt;b&gt; &amp; c'"


def test_notifier_survives_a_command_line_that_looks_like_an_option():
    send = _FakeSend()
    m.Notifier(send=send).touch_started("-bash")
    assert send.calls[0][-3:] == ["--", "YubiKey is waiting for a touch", "-bash"]


def test_notifier_banner_only_when_all_waits_finished():
    send = _FakeSend()
    n = m.Notifier(send=send)

    n.touch_started("op A")
    n.touch_started("op B")
    n.touch_finished()  # one still active → no banner yet
    assert all("was in use" not in c for c in [" ".join(x) for x in send.calls])

    n.touch_finished()  # now idle → banner
    assert any("YubiKey was in use" in c for c in send.calls[-1])


def test_notifier_escapes_backslashes_for_notify_send():
    send = _FakeSend()
    m.Notifier(send=send).touch_started(r"grep \377 \074b")
    assert send.calls[0][-1] == r"grep \\377 \\074b"


def test_notifier_forgets_the_command_afterwards():
    send = _FakeSend()
    n = m.Notifier(send=send)
    n.touch_started("git commit -S")
    n.touch_finished()
    n.touch_started("")
    assert send.calls[-1][-1] == "YubiKey is waiting for a touch"


def test_notifier_does_not_replace_a_popup_that_is_gone(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(m.time, "monotonic", lambda: now[0])
    send = _FakeSend()
    n = m.Notifier(send=send)
    n.touch_started("a")
    n.touch_finished()
    n.touch_started("b")  # the banner is still up: reuse it
    n.touch_finished()
    now[0] += m.POST_TOUCH_MS / 1000 + 1
    n.touch_started("c")
    assert [c[c.index("-r") + 1] for c in send.calls] == ["0", "42", "42", "42", "0"]


def test_a_failing_notify_send_does_not_log_the_command_line(tmp_path, monkeypatch, caplog):
    fake = tmp_path / "notify-send"
    fake.write_text("#!/bin/sh\necho no bus >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    with caplog.at_level(logging.ERROR):
        m.Notifier().touch_started("curl -u user:SECRET x")
    assert "no bus" in caplog.text and "SECRET" not in caplog.text


def test_handle_message_ignores_non_gpg(monkeypatch):
    send = _FakeSend()
    n = m.Notifier(send=send)
    m.handle_message("U2F_1", n)
    m.handle_message("MAC_0", n)
    assert send.calls == []


# --- end-to-end socket loop ------------------------------------------------

def test_a_lost_connection_ends_the_touch(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "resolve_gpg_context", lambda: "ssh myhost")
    path = str(tmp_path / "ytd.socket")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def feed():
        for data in (b"GPG_1", b"GPG_1GPG_0"):
            conn, _ = srv.accept()
            conn.sendall(data)
            conn.close()

    t = threading.Thread(target=feed)
    t.start()
    send = _FakeSend()
    notifier = m.Notifier(send=send)
    m.serve(path, notifier)
    m.serve(path, notifier)
    t.join()
    srv.close()
    summaries = [c[c.index("--") + 1] for c in send.calls]
    assert summaries == ["YubiKey is waiting for a touch", "YubiKey was in use"] * 2


def test_serve_reads_framed_messages_from_socket(tmp_path, monkeypatch):
    # Resolve context without touching the real system.
    monkeypatch.setattr(m, "resolve_gpg_context", lambda: "ssh myhost")

    path = str(tmp_path / "ytd.socket")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def feed():
        conn, _ = srv.accept()
        # Two GPG events split across recv boundaries, plus an ignored U2F one.
        conn.sendall(b"GPG_1U2F_1GP")
        conn.sendall(b"G_0")
        conn.close()

    t = threading.Thread(target=feed)
    t.start()

    send = _FakeSend()
    notifier = m.Notifier(send=send)
    m.serve(path, notifier)  # returns when the server closes the connection
    t.join()
    srv.close()

    summaries = [" ".join(c) for c in send.calls]
    assert any("waiting for a touch" in s and "ssh myhost" in s for s in summaries)
    assert any("was in use" in s for s in summaries)
