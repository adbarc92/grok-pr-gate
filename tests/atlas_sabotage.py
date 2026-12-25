"""Sabotage fixtures proving every Atlas gate in docs/atlas/gates.json fails on violation.

Run directly: ``uv run --offline python tests/atlas_sabotage.py`` (or via pytest).
Each fixture copies ``src/`` to an isolated temp directory, mutates one guarded
invariant, runs the exact ``check`` command from ``docs/atlas/gates.json`` with
``PYTHONPATH`` pointing at the sabotaged source, and asserts a non-zero exit.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATES_FILE = ROOT / "docs" / "atlas" / "gates.json"


def _gate_command(gate_id: str) -> str:
    data = json.loads(GATES_FILE.read_text(encoding="utf-8"))
    for gate in data["gates"]:
        if gate["id"] == gate_id:
            return str(gate["check"])
    raise KeyError(f"Gate not found: {gate_id}")


def _run_sabotaged(gate_id: str, rel_file: str, target: str, replacement: str) -> int:
    cmd = _gate_command(gate_id)
    with tempfile.TemporaryDirectory(prefix=f"atlas-sabotage-{gate_id}-") as tmp:
        sabotaged_src = Path(tmp) / "src"
        shutil.copytree(ROOT / "src", sabotaged_src)
        file_path = sabotaged_src / rel_file
        original = file_path.read_text(encoding="utf-8")
        assert target in original, f"Sabotage target not found in {rel_file}"
        file_path.write_text(original.replace(target, replacement, 1), encoding="utf-8")

        env = os.environ.copy()
        env["PYTHONPATH"] = str(sabotaged_src)
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
        env["GIT_CONFIG_VALUE_0"] = "false"
        # Execute the exact gate command string from gates.json with sys.executable
        # substituted only when uv run trampoline isn't desired; keep exact test args.
        prefix = "uv run --offline python "
        if cmd.startswith(prefix):
            run_cmd = f'"{sys.executable}" {cmd[len(prefix):]}'
        else:
            run_cmd = cmd
        proc = subprocess.run(
            run_cmd,
            cwd=str(ROOT),
            env=env,
            shell=True,
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode


def sabotage_worker_fence() -> int:
    return _run_sabotaged(
        "worker-fence.G1",
        "grok_pr_gate/worker.py",
        "if post_grade.tampered_paths:",
        "if False and post_grade.tampered_paths:",
    )


def sabotage_tool_jail_intake() -> int:
    return _run_sabotaged(
        "tool-jail-intake.G1",
        "grok_pr_gate/intake.py",
        "if item.previous_path and item.previous_path != item.path:",
        "if False and item.previous_path:",
    )


def sabotage_verdict_gate() -> int:
    return _run_sabotaged(
        "verdict-gate.G1",
        "grok_pr_gate/schema.py",
        'if verdict.blocking_findings and verdict.verdict == "PASS":',
        'if False and verdict.blocking_findings and verdict.verdict == "PASS":',
    )


def main() -> int:
    results = {
        "worker-fence.G1": sabotage_worker_fence(),
        "tool-jail-intake.G1": sabotage_tool_jail_intake(),
        "verdict-gate.G1": sabotage_verdict_gate(),
    }
    print(json.dumps(results, indent=2))
    failed_to_catch = [gid for gid, rc in results.items() if rc == 0]
    if failed_to_catch:
        print(f"ERROR: gates did not fail under sabotage: {failed_to_catch}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
