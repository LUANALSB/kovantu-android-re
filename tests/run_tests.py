"""Roda a suíte sem pytest: python3 tests/run_tests.py"""
import sys, tempfile, traceback
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import test_core, test_full
passed = failed = 0
for mod in (test_core, test_full):
  for name in sorted(dir(mod)):
      if name.startswith("test_"):
          with tempfile.TemporaryDirectory() as d:
              try:
                  getattr(mod, name)(Path(d)); passed += 1; print("PASS", name)
              except Exception:
                  failed += 1; print("FAIL", name); traceback.print_exc()
print(f"{passed} passaram, {failed} falharam")
raise SystemExit(1 if failed else 0)
