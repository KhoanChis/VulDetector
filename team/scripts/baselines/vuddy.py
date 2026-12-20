"""Generate or import binary VUDDY-style benchmark scores for C1."""

import argparse
import csv
import math
from functools import lru_cache
from hashlib import md5
from pathlib import Path
from time import perf_counter

from token_sim import LABEL_COLUMNS, function_pairs, read_rows, update_scores


INPUT_COLUMNS = ("cve", "version", "sim_v", "sim_p", "time_s")
TYPE_NODES = {"primitive_type", "sized_type_specifier", "type_identifier"}
LITERAL_NODES = {"char_literal", "string_literal", "number_literal"}
DECLARATOR_NODES = {
    "array_declarator", "function_declarator", "parenthesized_declarator", "pointer_declarator",
}


def walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def declarator_name(node):
    while node is not None and node.type != "identifier":
        if node.type == "parenthesized_declarator":
            node = node.named_children[0] if node.named_children else None
        else:
            node = node.child_by_field_name("declarator")
    return node


def normalized_tokens(root, source):
    bindings = {}
    replacements = {}
    for node in walk(root):
        if node.type == "parameter_declaration":
            names = [declarator_name(node.child_by_field_name("declarator"))]
            scope = node.parent.parent if node.parent is not None else None
            while scope is not None and scope.type in DECLARATOR_NODES:
                scope = scope.parent
            if scope is None or scope.type != "function_definition":
                continue
            marker = b"\0FPARAM"
        elif node.type == "declaration":
            names = [declarator_name(child) for child in node.children_by_field_name("declarator")]
            scope = node.parent
            while scope is not None and scope.type not in {"compound_statement", "for_statement"}:
                scope = scope.parent
            if scope is None:
                continue
            marker = b"\0LVAR"
        else:
            continue
        for name in names:
            if name is not None:
                replacements[name.start_byte] = marker
                text = source[name.start_byte:name.end_byte]
                bindings.setdefault(text, []).append((name.end_byte, scope.end_byte, marker))

    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "comment" or node.is_missing:
            continue
        if node.type in TYPE_NODES:
            yield b"\0DTYPE"
        elif node.type in LITERAL_NODES or not node.child_count:
            text = source[node.start_byte:node.end_byte]
            if not text or text.isspace():
                continue
            parent = node.parent
            if (node.type == "identifier" and parent is not None
                    and parent.type == "call_expression"
                    and node == parent.child_by_field_name("function")):
                yield b"\0FUNCCALL"
            elif node.type == "identifier":
                active = [(start, marker) for start, end, marker in bindings.get(text, ())
                          if start <= node.start_byte < end]
                yield replacements.get(node.start_byte, max(active)[1] if active else text)
            else:
                yield text
        else:
            stack.extend(reversed(node.children))


@lru_cache(maxsize=1)
def c_parser():
    import tree_sitter_c
    from tree_sitter import Language, Parser

    return Parser(Language(tree_sitter_c.language()))


@lru_cache(maxsize=512)
def fingerprint(path):
    source = path.read_text(encoding="utf-8-sig").encode("utf-8")
    root = c_parser().parse(source).root_node
    tokens = tuple(normalized_tokens(root, source))
    if not tokens:
        raise ValueError(f"{path}: no comparable tokens")
    digest = md5(usedforsecurity=False)
    for token in tokens:
        digest.update(len(token).to_bytes(4, "big"))
        digest.update(token)
    return digest.digest(), root.has_error


def generate_scores(data, labels_path):
    # Clear cached input paths and fingerprints when called repeatedly in one process.
    fingerprint.cache_clear()
    output = []
    recovered = set()
    for cve, version, target, vulnerable, patched in function_pairs(data, labels_path):
        start = perf_counter()
        try:
            fingerprints = []
            for path in (target, vulnerable, patched):
                digest, has_error = fingerprint(path)
                fingerprints.append(digest)
                if has_error:
                    recovered.add(path)
            actual, reference_v, reference_p = fingerprints
        except (OSError, ValueError) as error:
            raise ValueError(f"{cve}/{version}: {error}") from error
        output.append(("vuddy", "default", cve, version, int(actual == reference_v),
                       int(actual == reference_p), "", perf_counter() - start))
    if not output:
        raise ValueError("no pairs with t_present=1")
    if recovered:
        print(f"Tree-sitter recovered partial syntax in {len(recovered)} unique function files.")
    return sorted(output)


def load_scores(labels_path, input_path):
    labels = {}
    for where, row in read_rows(labels_path, LABEL_COLUMNS):
        pair = row["cve"], row["version"]
        if not all(pair) or pair in labels:
            raise ValueError(f"{where}: empty or duplicate label pair {pair}")
        present, label = row["t_present"], row["label"]
        if present not in {"0", "1"} or label not in {"0", "1", "NA"}:
            raise ValueError(f"{where}: invalid t_present or label")
        labels[pair] = present == "1"

    scores = {}
    for where, row in read_rows(input_path, INPUT_COLUMNS):
        pair = row["cve"], row["version"]
        if pair not in labels:
            raise ValueError(f"{where}: unknown pair {pair}")
        if not labels[pair]:
            raise ValueError(f"{where}: no target function for {pair}")
        if pair in scores:
            raise ValueError(f"{where}: duplicate score pair {pair}")
        sim_v, sim_p = row["sim_v"], row["sim_p"]
        if sim_v not in {"0", "1"} or sim_p not in {"0", "1"}:
            raise ValueError(f"{where}: sim_v and sim_p must each be 0 or 1")
        try:
            seconds = float(row["time_s"])
        except ValueError as error:
            raise ValueError(f"{where}: invalid time_s") from error
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError(f"{where}: time_s must be finite and nonnegative")
        scores[pair] = ("vuddy", "default", *pair, sim_v, sim_p, "", seconds)

    if not scores:
        raise ValueError(f"{input_path}: no VUDDY scores")
    missing = sorted(pair for pair, present in labels.items() if present and pair not in scores)
    if missing:
        examples = ", ".join(f"{cve}/{version}" for cve, version in missing[:5])
        raise ValueError(f"{input_path}: missing {len(missing)} score pairs: {examples}")
    return [scores[pair] for pair in sorted(scores)]


def main():
    team = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Import a precomputed binary score CSV")
    parser.add_argument("--data-dir", type=Path, default=team / "data",
                        help="Dataset and function directories for fingerprint generation")
    parser.add_argument("--labels", type=Path, help="Defaults to labels.csv under --data-dir")
    parser.add_argument("--scores", type=Path, default=team / "results/scores.csv")
    args = parser.parse_args()
    try:
        labels_path = args.labels or args.data_dir / "labels.csv"
        inputs = {labels_path.resolve(), (args.data_dir / "dataset.csv").resolve()}
        if args.input is not None:
            inputs.add(args.input.resolve())
        if args.scores.resolve() in inputs:
            raise ValueError("scores output must differ from input files")
        if args.input is None:
            scores = generate_scores(args.data_dir, labels_path)
        else:
            scores = load_scores(labels_path, args.input)
        update_scores(args.scores, scores, method="vuddy")
    except ModuleNotFoundError as error:
        parser.exit(1, f"Error: fingerprint generation requires tree-sitter and tree-sitter-c ({error})\n")
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Wrote {len(scores)} vuddy score rows to {args.scores}")


if __name__ == "__main__":
    main()
