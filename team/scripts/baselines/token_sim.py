"""Score explicitly selected function pairs for the C2 defensive benchmark."""

import argparse
import csv
import os
import sys
import tempfile
from difflib import SequenceMatcher
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eval import LABEL_COLUMNS, SCORE_COLUMNS, read_rows


@lru_cache(maxsize=512)
def tokens(path):
    from pygments import lex
    from pygments.lexers import CLexer
    from pygments.token import Comment, Literal, Name, Text

    result = []
    in_string = False
    for kind, value in lex(path.read_text(encoding="utf-8-sig"), CLexer()):
        if kind in Comment or (kind in Text and value.isspace()):
            continue
        if kind in Name:
            result.append("ID")
        elif kind in Literal:
            if kind in Literal.String and in_string:
                continue
            result.append("LIT")
        else:
            result.append(value)
        in_string = kind in Literal.String
    if not result:
        raise ValueError(f"{path}: no comparable tokens")
    return result


@lru_cache(maxsize=32)
def extracted_functions(folder):
    return tuple(path for path in folder.iterdir() if path.is_file()) if folder.is_dir() else ()


def function_path(data, version, source, function):
    folder = data / "func" / version
    source = Path(source.replace("\\", "/"))
    if source.anchor or ".." in source.parts or not function.isidentifier():
        raise ValueError(f"invalid source or function: {source}/{function}")
    pattern = f"{source.name}#*#{function}#*.c".casefold()
    plain = folder / source / f"{function}.c"
    candidates = {plain} if plain.is_file() else set()
    candidates.update(path for path in extracted_functions(folder)
                      if path.name.casefold() == f"{function}.c".casefold()
                      or fnmatchcase(path.name.casefold(), pattern))
    if len(candidates) != 1:
        raise ValueError(f"{version}/{source}/{function}: expected one function file, "
                         f"found {len(candidates)} under {folder}")
    return candidates.pop()


def function_pairs(data, labels_path=None):
    dataset = {}
    for where, row in read_rows(data / "dataset.csv", ("cve", "src_file", "function")):
        cve = row["cve"]
        if not all(row.values()) or cve in dataset:
            raise ValueError(f"{where}: empty dataset field or duplicate CVE")
        dataset[cve] = row["src_file"], row["function"]

    seen = set()
    for where, row in read_rows(labels_path or data / "labels.csv", LABEL_COLUMNS):
        cve, version = pair = row["cve"], row["version"]
        if not all(pair) or pair in seen or cve not in dataset:
            raise ValueError(f"{where}: empty or duplicate pair, or CVE absent from dataset: {pair}")
        if any(Path(value).name != value or value in {".", ".."} or "\\" in value
               for value in pair):
            raise ValueError(f"{where}: invalid CVE or version path component: {pair}")
        seen.add(pair)
        if row["t_present"] not in {"0", "1"} or row["label"] not in {"0", "1", "NA"}:
            raise ValueError(f"{where}: invalid t_present or label")
        if row["t_present"] == "0":
            continue
        try:
            target = function_path(data, version, *dataset[cve])
        except (OSError, ValueError) as error:
            raise ValueError(f"{cve}/{version}: {error}") from error
        references = data / "vuln" / cve
        yield cve, version, target, references / "V.c", references / "P.c"


def score_pairs(data):
    output = []
    for cve, version, target_path, vulnerable, patched in function_pairs(data):
        start = perf_counter()
        try:
            target = tokens(target_path)
            sim_v, sim_p = [
                SequenceMatcher(None, target, tokens(reference), autojunk=False).ratio()
                for reference in (vulnerable, patched)
            ]
        except (OSError, ValueError) as error:
            raise ValueError(f"{cve}/{version}: {error}") from error
        output.append(("token", "default", cve, version, sim_v, sim_p, "", perf_counter() - start))

    if not output:
        raise ValueError("no pairs with t_present=1")
    return sorted(output)


def update_scores(path, output, *, method="token"):
    columns, existing = list(SCORE_COLUMNS), []
    if path.exists():
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            columns = reader.fieldnames or []
            if set(SCORE_COLUMNS) - set(columns) or len(columns) != len(set(columns)):
                raise ValueError(f"{path}: invalid score header")
            for row in reader:
                if None in row or any(value is None for value in row.values()):
                    raise ValueError(f"{path}:{reader.line_num}: row length differs from header")
                if row["method"].strip() != method:
                    existing.append(row)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as staging:
        staged = Path(staging) / path.name
        with staged.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            writer.writeheader()
            writer.writerows(existing)
            writer.writerows(dict(zip(SCORE_COLUMNS, row)) for row in output)
        os.replace(staged, path)


def main():
    team = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=team / "data")
    parser.add_argument("--scores", type=Path, default=team / "results" / "scores.csv")
    args = parser.parse_args()
    try:
        output = score_pairs(args.data_dir)
        update_scores(args.scores, output)
    except ModuleNotFoundError as error:
        parser.exit(1, f"Error: C2 requires Pygments ({error})\n")
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Wrote {len(output)} token score rows to {args.scores}")


if __name__ == "__main__":
    main()
