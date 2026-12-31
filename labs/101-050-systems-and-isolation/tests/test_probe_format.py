"""The probe's table has a fixed shape, so two runs can be compared. These run anywhere."""

from __future__ import annotations

import json

from isolab import probe


def _result(label: str, answers: dict[str, str], fresh: list[str] | None = None) -> dict:
    return {
        "label": label,
        "context": {
            "uid": 0,
            "euid": 0,
            "pid": 1,
            "hostname": "box",
            "capabilities": ["sys_admin", "sys_chroot"],
            "no_new_privs": "0",
            "seccomp": "0",
            "uid_map": "0 0 4294967295",
            "namespaces": {},
            "new_namespaces": fresh,
        },
        "answers": [
            {"key": key, "answer": answers.get(key, "yes"), "detail": f"detail for {key}"}
            for key, _ in probe.QUESTIONS
        ],
    }


def test_the_table_has_one_row_per_question_in_a_fixed_order():
    table = probe.format_table(_result("ordinary", {})).splitlines()
    rows = table[-len(probe.QUESTIONS) :]
    assert [row[2:29].rstrip() for row in rows] == [question for _, question in probe.QUESTIONS]


def test_every_answer_sits_in_the_same_column():
    table = probe.format_table(_result("mixed", {"files": "no", "mount": "own"})).splitlines()
    rows = table[-len(probe.QUESTIONS) :]
    assert [row[30:36].strip() for row in rows] == ["no", "yes", "yes", "yes", "own", "yes", "yes"]
    assert rows[0].endswith("detail for files")


def test_the_header_names_the_label_ids_capabilities_and_new_namespaces():
    table = probe.format_table(_result("02d pid mount root uts", {}, fresh=["pid", "mnt", "uts"]))
    assert table.splitlines()[0] == "probe: 02d pid mount root uts"
    assert "uid=0 euid=0 pid=1 hostname=box" in table
    assert "capabilities: 2: sys_admin sys_chroot" in table
    assert "new namespaces: pid mnt uts" in table


def test_the_header_says_when_nothing_is_new_and_when_there_is_no_baseline():
    assert "none (all shared with the baseline)" in probe.format_table(_result("a", {}, fresh=[]))
    assert "no baseline to compare with" in probe.format_table(_result("a", {}, fresh=None))


def test_the_matrix_has_one_column_per_run_and_one_row_per_question():
    first = _result("01 ordinary process", {})
    last = _result("06 all layers", {key: "no" for key, _ in probe.QUESTIONS})
    matrix = probe.format_matrix([first, last]).splitlines()
    assert "   1  01 ordinary process" in matrix
    assert "   2  06 all layers" in matrix
    rows = [line for line in matrix if line.startswith(tuple(q for _, q in probe.QUESTIONS))]
    assert len(rows) == len(probe.QUESTIONS)
    assert all(row.split()[-2:] == ["yes", "no"] for row in rows)


def test_saved_runs_load_in_file_name_order(tmp_path):
    (tmp_path / "02-b.json").write_text(json.dumps(_result("second", {})))
    (tmp_path / "01-a.json").write_text(json.dumps(_result("first", {})))
    assert [run["label"] for run in probe.load_results(str(tmp_path))] == ["first", "second"]


def test_capability_masks_decode_to_names():
    # 0xa80425fb is the default set Docker gives a container.
    names = probe.decode_capabilities(0xA80425FB)
    assert len(names) == 14
    assert "sys_admin" not in names and "sys_module" not in names
    assert {"chown", "setuid", "net_raw", "sys_chroot", "mknod"} <= set(names)
    assert probe.decode_capabilities(0) == []
    assert probe.decode_capabilities(1 << 21) == ["sys_admin"]


def test_a_namespace_counts_as_new_only_when_the_baseline_does_not_have_it():
    current = {"uts": "uts:[2]", "net": "net:[1]", "mnt": "mnt:[1]"}
    assert probe.new_namespaces(current, "uts:[1] net:[1] mnt:[1]") == ["uts"]
    assert probe.new_namespaces(current, "uts:[2] net:[1] mnt:[1]") == []
    assert probe.new_namespaces(current, "") is None
    assert probe.new_namespaces({}, "uts:[1]") is None


def test_an_allowed_change_is_own_only_inside_a_new_namespace():
    assert probe._scope({"new_namespaces": ["uts"]}, "uts")[0] == "own"
    assert probe._scope({"new_namespaces": ["uts"]}, "mnt")[0] == "yes"
    assert probe._scope({"new_namespaces": None}, "uts")[0] == "yes"
