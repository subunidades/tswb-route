"""Runs the code cells of the demo notebook, so the example cannot silently break."""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
path = Path(__file__).resolve().parent.parent / "ml" / "shortest_path_ml_demo.ipynb"
scope = {}
for cell in json.loads(path.read_text(encoding="utf-8"))["cells"]:
    if cell["cell_type"] == "code":
        exec("".join(cell["source"]), scope)
assert scope["path"][0] == "A" and scope["path"][-1] == "E"
print("NOTEBOOK CHECK PASSED")
