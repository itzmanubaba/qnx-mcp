import re
from pathlib import Path

import pytest

from qnx_mcp.porting_kb import (
    CATEGORIES,
    PORTING_RULES,
    SEVERITIES,
    audit_directory,
    get_rule,
    lookup_rules,
    match_diagnostics,
    porting_guide_markdown,
    strip_c_comments,
)

REPO = Path(__file__).resolve().parents[1]
RULE_IDS = [r.id for r in PORTING_RULES]


def test_lookup_socket_rule():
    hits = lookup_rules("io-sock")
    assert any(r["id"] == "QNX8-SOCK-001" for r in hits)


def test_lookup_aps_removed_rule():
    hits = lookup_rules("SCHED_APS")
    assert hits[0]["id"] == "QNX8-APS-003"


def test_match_compiler_diagnostics():
    sample_err = (
        "ring_server.c:20: undefined reference to `socket'\n"
        "ring_server.c:10:10: fatal error: sys/epoll.h: No such file or directory"
    )
    ids = {h["id"] for h in match_diagnostics(sample_err)}
    assert {"QNX8-SOCK-001", "QNX8-EPOLL-002"} <= ids


def test_audit_linux_port_demo():
    findings = audit_directory(REPO / "samples" / "linux_port_demo")
    ids = {f["rule_id"] for f in findings}
    assert {"QNX8-EPOLL-002", "QNX8-AFFINITY-004", "QNX8-SOCK-001"} <= ids
    sock = next(f for f in findings if f["rule_id"] == "QNX8-SOCK-001")
    assert sock["file"] == "Makefile" and sock["line"] > 0
    assert sock["evidence"]["snippet"].startswith("int sock = socket(")


def test_audit_ported_demo_is_clean_of_errors():
    findings = audit_directory(REPO / "samples" / "linux_port_demo_ported")
    assert [f for f in findings if f["severity"] == "error"] == []


def test_knowledge_base_size_and_unique_ids():
    assert len(PORTING_RULES) == 36  # README and the Codelab quote this count
    assert len(set(RULE_IDS)) == len(RULE_IDS)
    assert all(re.fullmatch(r"QNX8-[A-Z0-9]+-\d{3}", i) for i in RULE_IDS)


def test_knowledge_base_covers_required_topics():
    text = " ".join(f"{r.title} {r.explanation} {r.qnx8_fix} {r.source_pattern} {r.keywords}" for r in PORTING_RULES)
    for needle in [
        "-lsocket",
        "TCP_NOPUSH",
        "SO_REUSEPORT",
        "AF_UNIX",
        "epoll",
        "eventfd",
        "signalfd",
        "timerfd",
        "inotify",
        "APS",
        "pthread_setaffinity_np",
        "SCHED_BATCH",
        "SCHED_IDLE",
        "prctl",
        "execinfo",
        "malloc_trim",
        "mallinfo",
        "endian.h",
        "memfd_create",
        "gettid",
        "_QNX_SOURCE",
        "SCHED_SPORADIC",
        "SIGEV_PULSE",
        "ThreadCtl(_NTO_TCTL_RUNMASK",
    ]:
        assert needle.lower() in text.lower(), needle
    assert {r.category for r in PORTING_RULES} == set(CATEGORIES)


@pytest.mark.parametrize("rule", PORTING_RULES, ids=RULE_IDS)
def test_rule_is_well_formed_and_fires_on_its_example(rule):
    assert rule.category in CATEGORIES and rule.severity in SEVERITIES
    assert rule.example or rule.diag_example
    if rule.example:
        assert re.search(rule.source_pattern, rule.example), "source_pattern must match example"
    if rule.diag_example:
        assert re.search(rule.diag_pattern, rule.diag_example, re.I), "diag_pattern must match diag_example"
    assert "qnx 7" not in rule.qnx8_fix.lower()


def test_aps_rule_states_removal_and_qnx8_alternatives():
    r = get_rule("qnx8-aps-003")
    assert "removed" in r.title.lower()
    assert "SCHED_SPORADIC" in r.qnx8_fix and "_NTO_TCTL_RUNMASK" in r.qnx8_fix


def test_lookup_ranks_exact_id_first_and_respects_limit_and_category():
    assert lookup_rules("QNX8-TIMERFD-014")[0]["id"] == "QNX8-TIMERFD-014"
    assert len(lookup_rules("socket", limit=2)) <= 2
    assert all(r["category"] == "scheduling" for r in lookup_rules("priority", category="scheduling"))
    assert lookup_rules("   ") == []


def test_lookup_by_api_name_and_error_text():
    assert lookup_rules("pthread_setaffinity_np")[0]["id"] == "QNX8-AFFINITY-004"
    assert lookup_rules("cannot find -lrt")[0]["id"] == "QNX8-LIBS-032"


def test_comment_and_string_stripping_avoids_false_positives(tmp_path):
    (tmp_path / "a.c").write_text(
        "/* uses <sys/epoll.h> in a comment */\n"
        "// eventfd(0, 0) in a comment\n"
        'perror("epoll_create1");\n'
        'FILE *f = fopen("/proc/meminfo", "r");\n'
    )
    ids = [f["rule_id"] for f in audit_directory(tmp_path)]
    assert ids == ["QNX8-PROCFS-025"]


def test_strip_c_comments_preserves_line_numbers():
    src = "a\n/* x\n y */ b\n// c\nd"
    assert strip_c_comments(src).count("\n") == src.count("\n")


def test_audit_build_rules_only_apply_to_build_files(tmp_path):
    (tmp_path / "CMakeLists.txt").write_text(
        'if(CMAKE_SYSTEM_NAME STREQUAL "Linux")\n target_link_libraries(x rt)\nendif()\n'
    )
    (tmp_path / "Makefile").write_text("LDLIBS = -lpthread -lrt\n")
    (tmp_path / "x.c").write_text('const char *s = "-lrt";\n')
    findings = audit_directory(tmp_path)
    assert {(f["file"], f["rule_id"]) for f in findings} == {
        ("CMakeLists.txt", "QNX8-CMAKE-033"),
        ("Makefile", "QNX8-LIBS-032"),
    }


def test_socket_link_check_satisfied_by_cmake(tmp_path):
    (tmp_path / "s.c").write_text("int main(void){ return socket(2,2,0); }\n")
    (tmp_path / "CMakeLists.txt").write_text("add_executable(s s.c)\ntarget_link_libraries(s PRIVATE socket)\n")
    assert not [f for f in audit_directory(tmp_path) if f["rule_id"] == "QNX8-SOCK-001"]


def test_audit_skips_build_output_dirs(tmp_path):
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "gen.c").write_text("#include <sys/epoll.h>\n")
    assert audit_directory(tmp_path) == []


def test_porting_guide_markdown_lists_every_rule():
    md = porting_guide_markdown()
    assert md.startswith("# QNX OS 8.0")
    assert all(i in md for i in RULE_IDS)


def _audit_source(tmp_path, code: str) -> dict[int, dict]:
    (tmp_path / "x.c").write_text(code)
    return {f["line"]: f for f in audit_directory(tmp_path) if f["rule_id"] == "QNX8-EPOLL-002"}


def test_findings_in_linux_only_branches_are_info_not_errors(tmp_path):
    """A correct port keeps the Linux path under #ifdef __linux__; those lines were once counted as errors."""
    code = """#ifdef __linux__
#include <sys/epoll.h>
int a = epoll_create1(0);
#elif defined(__QNX__)
int b = epoll_create1(0);
#else
int c = epoll_create1(0);
#endif
#if defined(__linux__)
int d = epoll_create1(0);
#endif
int e = epoll_create1(0);
"""
    f = _audit_source(tmp_path, code)
    for line in (2, 3, 7, 10):  # Linux-only, or the #else after a branch QNX always takes: reported, but as info
        assert f[line]["severity"] == "info" and f[line]["original_severity"] == "error"
        assert f[line]["not_compiled_on_qnx"] is True
    for line in (5, 12):  # the QNX branch and unguarded code
        assert f[line]["severity"] == "error" and "not_compiled_on_qnx" not in f[line]


def test_nested_and_negated_preprocessor_branches(tmp_path):
    code = """#ifndef __linux__
int q1 = epoll_create1(0);
#else
int l1 = epoll_create1(0);
#  if HAVE_EXTRA
int l2 = epoll_create1(0);
#  endif
#endif
#ifdef __QNX__
int q2 = epoll_create1(0);
#else
int l3 = epoll_create1(0);
#endif
#if FEATURE_X
#  ifdef __linux__
int l4 = epoll_create1(0);
#  endif
int u1 = epoll_create1(0);
#endif
#if defined(__linux__) || defined(__APPLE__)
int l5 = epoll_create1(0);
#endif
#if defined(__linux__) || defined(SOMETHING)
int u2 = epoll_create1(0);
#endif
#if !defined(__QNX__) && FEATURE_X
int l6 = epoll_create1(0);
#endif
"""
    f = _audit_source(tmp_path, code)
    sev = {line: f[line]["severity"] for line in f}
    linux_only = {4, 6, 12, 16, 21, 27}  # #else of #ifndef __linux__ (and nested inside it), #else of #ifdef __QNX__,
    #                                     nested #ifdef __linux__, an all-non-QNX ||, and a && with !defined(__QNX__)
    on_qnx = {2, 10, 18, 24}  # the QNX branches, code after a nested #endif, and an undecidable || stay errors
    assert {line for line, s in sev.items() if s == "info"} == linux_only
    assert {line for line, s in sev.items() if s == "error"} == on_qnx


def test_socket_use_only_in_linux_branch_does_not_demand_lsocket(tmp_path):
    (tmp_path / "Makefile").write_text("all:\n\t$(CC) x.c -o x\n")
    (tmp_path / "x.c").write_text("#ifdef __linux__\nint s = socket(AF_INET, SOCK_DGRAM, 0);\n#endif\n")
    assert "QNX8-SOCK-001" not in {f["rule_id"] for f in audit_directory(tmp_path)}
    (tmp_path / "x.c").write_text("int s = socket(AF_INET, SOCK_DGRAM, 0);\n")
    assert "QNX8-SOCK-001" in {f["rule_id"] for f in audit_directory(tmp_path)}


def _guard_lines(tmp_path, code: str) -> set[int]:
    (tmp_path / "g.c").write_text(code)
    return {f["line"] for f in audit_directory(tmp_path) if f["rule_id"] == "QNX8-LINUXGUARD-035"}


def test_linux_guard_rule_fires_only_where_there_is_no_qnx_branch(tmp_path):
    """QNX8-LINUXGUARD-035 ("no QNX alternative") once fired on every #ifdef __linux__ of a finished port."""
    code = """#ifdef __linux__
int a;
#endif
#ifdef __linux__
int b;
#elif defined(__QNX__)
int c;
#endif
#if defined(__linux__)
int d;
#else
int e;
#endif
#if defined(__QNXNTO__)
int f;
#elif defined(__linux__)
int g;
#endif
#ifdef __linux__
#  ifdef __QNX__
int h;
#  endif
#endif
"""
    # line 1: no QNX branch; 4: has #elif defined(__QNX__); 9: only a generic #else; 16: chain opened by __QNXNTO__;
    # 19: the nested #ifdef __QNX__ is a different chain, so the outer one still has no QNX alternative
    assert _guard_lines(tmp_path, code) == {1, 9, 19}


def test_syslog_rule_points_to_slog2_once_per_file(tmp_path):
    (tmp_path / "log.c").write_text(
        '#include <syslog.h>\nint main(void) { openlog("x", 0, 0); syslog(LOG_INFO, "hi"); return 0; }\n'
    )
    found = [f for f in audit_directory(tmp_path) if f["rule_id"] == "QNX8-SYSLOG-036"]
    assert [(f["line"], f["severity"]) for f in found] == [(1, "info")]
    (top,) = lookup_rules("syslog", limit=1)
    assert top["id"] == "QNX8-SYSLOG-036"
    assert all(api in top["fix_snippet"] for api in ("slog2_buffer_set_config_t", "slog2_register", "slog2f"))
    assert "-lslog2" in lookup_rules("QNX8-SLOG2-008", limit=1)[0]["fix_snippet"]


def test_audit_skips_cmake_out_of_source_build_directories(tmp_path):
    """Out-of-source CMake dirs (`build-qnx-x86_64` or any subdir with CMakeCache.txt) must not be audited."""
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n")
    for build_name, add_cache in (("build-qnx-x86_64", False), ("custom_out", True)):
        bdir = tmp_path / build_name
        bdir.mkdir()
        if add_cache:
            (bdir / "CMakeCache.txt").write_text("CMAKE_SYSTEM_NAME:STRING=QNX\n")
        (bdir / "gen.c").write_text("#include <sys/epoll.h>\nint x = epoll_create1(0);\n")
        (bdir / "Makefile").write_text("LDLIBS += -lrt\n")
    assert audit_directory(tmp_path) == []
