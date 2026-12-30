"""The numbers of matching.json in a game's README: the badges, and a folded text that says what they mean.

    texts = readme.files(text of README.md, progress of matching.json, beside)     # {path in the repository: text}

The README has the place for them, `<!-- progress -->` and `<!-- /progress -->`. beside: what a game puts behind the badges on
their line, such as the badge of its build. stamped=False: the program is an ELF library, which does not say when it was linked.
"""
import math

from report import badges

MARK = "<!-- progress -->"


def cut(value):
    """A percentage for a sentence: two decimals, cut off, so that the text never says more than the badge."""
    return f"{math.floor(value * 100 + 1e-9) / 100:.2f}%"


def shown(numbers):
    out = [badges.percent("fuzzy", "fuzzy match", numbers["fuzzy_coverage_percent"]),
           badges.percent("exact", "exact match", numbers["exact_match_percent"])]
    if "executable_match_percent" in numbers:
        out.append(badges.percent("executable", "whole exe match", numbers["executable_match_percent"]))
    if numbers["exact_functions"] < numbers["functions"]:
        out.append(badges.count("functions", "functions matched", numbers["exact_functions"], numbers["functions"]))
    return out


def meaning(numbers, stamped=True):
    lines = [
        "**Fuzzy match**: the share of the original's code and data, by size, that lines up with ours. A function or variable "
        "that differs counts for the part that is the same, one that is not written for nothing.",
        f"**Exact match**: {numbers['exact_match_bytes']:,} of {numbers['total_bytes']:,} bytes of code and data are in functions "
        "and variables that are the original's byte for byte, addresses included. One differing byte and the whole function or "
        f"variable does not count. Code alone: {cut(100 * numbers['exact_code_bytes'] / max(numbers['code_bytes'], 1))}, data "
        f"alone: {cut(100 * numbers['exact_data_bytes'] / max(numbers['data_bytes'], 1))}."]
    if "executable_match_percent" in numbers:
        lines.append(
            f"**Whole exe match**: {numbers['executable_matched_bytes']:,} of {numbers['executable_bytes']:,} bytes of the linked "
            "program are the same as the original's at the same place in the file."
            + (" Only the four fields that say when it was linked are left out: the two time stamps, the checksum and the identity "
               "of the PDB file." if stamped else "")
            + (" It stays low until the end: what is missing or has another size moves everything behind it to another place."
               if numbers["exact_functions"] < numbers["functions"] else ""))
    rest = [f"{numbers[f'{kind}_functions']:,} {words}" for kind, words in (
        ("different", "are written but not exact"), ("unwritten", "are not written")) if numbers[f"{kind}_functions"]]
    lines.append(f"**Functions**: {numbers['exact_functions']:,} of {numbers['functions']:,} are exact"
                 + "".join(f", {text}" for text in rest) + "."
                 + (f" {numbers['library_functions']:,} of them are from the libraries that the original is linked with, such as "
                    f"the C runtime; {numbers['exact_library_functions']:,} of those are exact." if numbers["library_functions"] else ""))
    lines.append("Not counted are the bytes that only align the next function or variable, and the tables that the linker makes.")
    return lines


def files(text, numbers, beside="", stamped=True):
    """{path in the repository: text} of the README and its badges."""
    images = shown(numbers)
    block = (f"{badges.images(images)}{' ' + beside if beside else ''}\n\n<details>\n<summary>What the numbers mean</summary>\n\n"
             + "".join(f"- {line}\n" for line in meaning(numbers, stamped)) + "\n</details>\n")
    return {"README.md": badges.replace(text, "progress", block), **badges.files(images)}
