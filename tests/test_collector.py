import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "collector"))
import collector  # noqa: E402


def test_commands_are_fixed_lists_without_shell():
    cmd = collector.build_command("linux", "system", 200)
    assert cmd == ["journalctl", "-p", "warning..alert", "-n", "200", "-o", "json", "--no-pager"]
    assert collector.build_command("linux", "syslog", 50) == ["tail", "-n", "50", "/var/log/syslog"]
    win = collector.build_command("windows", "system", 200)
    assert win[0] == "powershell" and "Get-WinEvent -LogName System -MaxEvents 200" in win[-1]


def test_limit_is_clamped_and_validated():
    assert "-n" in collector.build_command("linux", "system", 10**9)
    assert collector.build_command("linux", "system", 10**9)[4] == str(collector.MAX_LIMIT)
    with pytest.raises(SystemExit):
        collector.clamp_limit("200; rm -rf /")


@pytest.mark.parametrize("osf,src", [("linux", "/etc/shadow"), ("linux", "../../etc/passwd"), ("windows", "security"), ("windows", "x; calc")])
def test_non_allowlisted_sources_refused(osf, src):
    with pytest.raises(SystemExit):
        collector.build_command(osf, src, 10)


def test_run_uses_no_shell(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw, cmd=cmd)
        class R: returncode, stdout, stderr = 0, "ok", ""
        return R()
    monkeypatch.setattr(collector.subprocess, "run", fake_run)
    out, err = collector.run_readonly(["echo", "x"])
    assert seen["shell"] is False and isinstance(seen["cmd"], list) and err is None and out == "ok"


def test_permission_error_reported_without_elevation(monkeypatch):
    class R: returncode, stdout, stderr = 1, "", "Permission denied"
    monkeypatch.setattr(collector.subprocess, "run", lambda *a, **k: R())
    out, err = collector.run_readonly(["tail", "/var/log/auth.log"])
    assert out == "" and "ne demande pas d'élévation" in err


def test_sanitize_masks_before_output():
    assert "Hunter2" not in collector.sanitize("db password=Hunter2\nok line")


def test_send_requires_https():
    with pytest.raises(SystemExit):
        collector._post("http://evil.example.org/api/x", "t", {})
