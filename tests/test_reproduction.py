import subprocess
import sys
from pathlib import Path


def test_T30_reproducibility_workflow(tmp_path):
    root = Path(__file__).resolve().parents[1]
    output = tmp_path / "evidence"
    result = subprocess.run([sys.executable, "scripts/run_all.py", "--sizes", "2",
                             "--repetitions", "2", "--warmup", "1",
                             "--output", str(output), "--internal-skip-reproduction"],
                            cwd=root, capture_output=True, text=True, timeout=150)
    assert result.returncode == 0, result.stdout + result.stderr
    check = subprocess.run([sys.executable, "scripts/verify_project.py", "--output", str(output)],
                           cwd=root, capture_output=True, text=True, timeout=40)
    assert check.returncode == 0, check.stdout + check.stderr

