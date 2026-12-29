"""matching.json, the file that every decompilation commits its results in and the website reads."""
import json
from pathlib import Path


def committed(report):
    """`report` without what changes on every rebuild and no tool reads from the file: the input and object hashes,
    the data member proof and each row's per-copy "objects" with their byte hashes and comparison stems."""
    kept = {k: v for k, v in report.items() if k not in ("inputs", "objects", "data_member_proof")}
    for kind in ("functions", "data"):
        kept[kind] = [{k: v for k, v in row.items() if k != "objects"} for row in report[kind]]
    return kept


def write_committed(path, report):
    """Write matching.json with one list entry (function, data symbol, ...) per line, so a rebuild
    diffs by row; the rows keep their order."""
    parts = []
    for key, value in committed(report).items():
        if isinstance(value, list) and value:
            text = "[\n" + ",\n".join("    " + json.dumps(item) for item in value) + "\n  ]"
        else:
            text = "{\n" + ",\n".join(f"    {json.dumps(k)}: {json.dumps(v)}" for k, v in value.items()) + "\n  }" \
                if isinstance(value, dict) and value else json.dumps(value)
        parts.append(f"  {json.dumps(key)}: {text}")
    Path(path).write_text("{\n" + ",\n".join(parts) + "\n}\n")
