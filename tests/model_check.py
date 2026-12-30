"""Fails if server/model.hpp does not match what ml/train.py produces."""
import re
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent.parent
header = root / "server" / "model.hpp"


def coefficients():
    body = re.search(r"kModel\[4\] = \{(.*?)\}", header.read_text()).group(1)
    return [float(x) for x in body.split(",")]


committed_text, committed = header.read_text(), coefficients()
runpy.run_path(str(root / "ml" / "train.py"))
fresh = coefficients()
header.write_text(committed_text)
assert all(abs(a - b) < 1e-8 for a, b in zip(committed, fresh)), (committed, fresh)
print("MODEL CHECK PASSED")
