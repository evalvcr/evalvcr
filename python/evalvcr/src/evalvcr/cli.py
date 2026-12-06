# python/evalvcr/src/evalvcr/cli.py
# language: Python >= 3.10 | zero external deps | CLI entrypoint (`evalvcr` / `python -m evalvcr`)

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, NoReturn, Sequence

from evalvcr._version import __version__
from evalvcr.diff import diff_cassettes, format_cassette_diff
from evalvcr.init_project import init_project
from evalvcr.cassette import (
    VALID_MODES,
    validate_cassette_v1,
    validate_report_v1,
)
from evalvcr.report import (
    format_pretty,
    to_json_pretty,
    to_markdown,
    to_sarif,
)
from evalvcr.runner import (
    clear_registered_suites,
    load_eval_files,
    run_evals,
)
from evalvcr.scrub import scrub_cassette


class EvalVCRCLIError(Exception):
    """Expected user/usage/path error mapped cleanly to exit code 2."""


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise EvalVCRCLIError(message)


def _resolve_cli_path(path_str: str) -> Path:
    if not path_str or "\x00" in path_str:
        raise EvalVCRCLIError(f"Invalid file path: {path_str!r}")
    return Path(path_str).resolve()


def _read_json_file(path_str: str) -> tuple[Path, dict[str, Any]]:
    path = _resolve_cli_path(path_str)
    if not path.exists():
        raise EvalVCRCLIError(f"File not found: {path_str}")
    if path.is_dir():
        raise EvalVCRCLIError(f"Expected a file but got directory: {path_str}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise EvalVCRCLIError(f"Unable to read file {path_str}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EvalVCRCLIError(f"Invalid JSON in {path_str}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise EvalVCRCLIError(f"Expected JSON object in {path_str}")
    return path, parsed


def _write_or_print(text: str, output_path: str | None) -> None:
    if output_path:
        out = _resolve_cli_path(output_path)
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise EvalVCRCLIError(f"Unable to write output file {output_path}: {exc}") from exc
    else:
        sys.stdout.write(text)


def _parse_threshold(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        val = float(raw)
    except ValueError as exc:
        raise EvalVCRCLIError(f"Invalid threshold value: {raw!r}") from exc
    if val < 0.0 or val > 1.0:
        raise EvalVCRCLIError(f"Threshold must be between 0 and 1, got {val}")
    return val


def _handle_init(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    target = args.dir_opt if args.dir_opt is not None else args.dir
    try:
        result = init_project(target, ci=bool(args.ci), force=bool(args.force))
    except (ValueError, OSError) as exc:
        raise EvalVCRCLIError(str(exc)) from exc

    if fmt == "json":
        sys.stdout.write(to_json_pretty(result))
        return 0

    lines = [f"Initialized evalvcr in {result['rootDir']}"]
    for item in result["created"]:
        lines.append(f"  created  {item}")
    for item in result["updated"]:
        lines.append(f"  updated  {item}")
    for item in result["skipped"]:
        lines.append(f"  skipped  {item} (already exists)")
    lines.extend(["", "Next steps:"])
    for step in result["nextSteps"]:
        lines.append(f"  {step}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _handle_run(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    threshold = _parse_threshold(args.threshold)
    clear_registered_suites()
    try:
        files = load_eval_files(args.paths)
    except FileNotFoundError as exc:
        raise EvalVCRCLIError(str(exc)) from exc
    except Exception as exc:
        raise EvalVCRCLIError(f"Failed to load eval file: {exc}") from exc

    if not files:
        raise EvalVCRCLIError(
            "No eval files found matching *_eval.py / eval_*.py / *.eval.py"
        )

    report = run_evals(
        mode=args.mode,
        threshold=threshold,
        fail_on=args.fail_on,
        cassette_dir=args.cassette_dir,
    )

    if fmt == "json":
        rendered = to_json_pretty(report)
    elif fmt == "sarif":
        rendered = to_json_pretty(to_sarif(report))
    elif fmt == "markdown":
        rendered = to_markdown(report)
    else:
        rendered = format_pretty(report)

    _write_or_print(rendered, args.output)
    return int(report["exitCode"])


def _handle_inspect(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    _, data = _read_json_file(args.file)
    schema_version = data.get("schemaVersion")
    if schema_version == "evalvcr.cassette.v1":
        res = validate_cassette_v1(data)
        if not res.valid:
            raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")
    elif schema_version == "evalvcr.report.v1":
        res = validate_report_v1(data)
        if not res.valid:
            raise EvalVCRCLIError(f"Invalid Report v1: {'; '.join(res.errors)}")
    else:
        raise EvalVCRCLIError(
            f"Unsupported or missing schemaVersion: {schema_version!r}"
        )

    rendered = to_json_pretty(data) if fmt == "json" else format_pretty(data)
    sys.stdout.write(rendered)
    return 0


def _handle_diff(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    _, baseline_data = _read_json_file(args.baseline)
    base_res = validate_cassette_v1(baseline_data)
    if not base_res.valid:
        raise EvalVCRCLIError(
            f"Invalid baseline Cassette v1 {args.baseline}: {'; '.join(base_res.errors)}"
        )

    _, actual_data = _read_json_file(args.actual)
    act_res = validate_cassette_v1(actual_data)
    if not act_res.valid:
        raise EvalVCRCLIError(
            f"Invalid actual Cassette v1 {args.actual}: {'; '.join(act_res.errors)}"
        )

    report = diff_cassettes(
        baseline_data,
        actual_data,
        ignore_response=bool(args.ignore_response),
    )
    rendered = format_cassette_diff(report, fmt)
    _write_or_print(rendered, args.output)
    return 1 if report["hasDrift"] else 0


def _handle_scrub(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    path, data = _read_json_file(args.file)
    res = validate_cassette_v1(data)
    if not res.valid:
        raise EvalVCRCLIError(f"Invalid Cassette v1: {'; '.join(res.errors)}")

    scrubbed = scrub_cassette(data)
    if args.write:
        path.write_text(to_json_pretty(scrubbed), encoding="utf-8")

    rendered = to_json_pretty(scrubbed) if fmt == "json" else format_pretty(scrubbed)
    sys.stdout.write(rendered)
    return 0


def _handle_export(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else args.format
    _, data = _read_json_file(args.file)
    res = validate_report_v1(data)
    if not res.valid:
        raise EvalVCRCLIError(f"Invalid Report v1: {'; '.join(res.errors)}")

    if fmt == "sarif":
        rendered = to_json_pretty(to_sarif(data))
    elif fmt == "markdown":
        rendered = to_markdown(data)
    else:
        rendered = to_json_pretty(data)

    _write_or_print(rendered, args.output)
    return 0


def build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="evalvcr",
        description="Local-first AI-agent & MCP evaluation and deterministic VCR cassette CLI",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"evalvcr {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    init_p = sub.add_parser("init", help="Scaffold starter evals, cassettes directory, and optional CI workflow")
    init_p.add_argument("dir", nargs="?", default=".", help="Target directory (default: .)")
    init_p.add_argument("--dir", dest="dir_opt", default=None, help="Target directory override")
    init_p.add_argument("--ci", action="store_true", help="Also generate .github/workflows/evalvcr.yml")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing scaffolded files")
    init_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    init_p.add_argument("--json", action="store_true", help="Alias for --format json")

    run_p = sub.add_parser("run", help="Run Python eval suites")
    run_p.add_argument("paths", nargs="*", help="Eval file or directory paths")
    run_p.add_argument(
        "--format",
        choices=("pretty", "json", "sarif", "markdown"),
        default="pretty",
    )
    run_p.add_argument("--json", action="store_true", help="Alias for --format json")
    run_p.add_argument("--mode", choices=sorted(VALID_MODES), default="replay")
    run_p.add_argument("--threshold", default=None)
    run_p.add_argument(
        "--fail-on",
        choices=("error", "warning", "off"),
        default="error",
    )
    run_p.add_argument("--cassette-dir", default=".evalvcr/cassettes")
    run_p.add_argument("--output", default=None)

    inspect_p = sub.add_parser("inspect", help="Inspect a Cassette v1 or Report v1 JSON file")
    inspect_p.add_argument("file", help="Path to cassette or report JSON file")
    inspect_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    inspect_p.add_argument("--json", action="store_true", help="Alias for --format json")

    diff_p = sub.add_parser("diff", help="Diff two Cassette v1 JSON files and report field-level drift")
    diff_p.add_argument("baseline", help="Path to baseline Cassette v1 JSON file")
    diff_p.add_argument("actual", help="Path to actual Cassette v1 JSON file")
    diff_p.add_argument(
        "--format",
        choices=("pretty", "json", "markdown"),
        default="pretty",
    )
    diff_p.add_argument("--json", action="store_true", help="Alias for --format json")
    diff_p.add_argument(
        "--ignore-response",
        action="store_true",
        help="Compare request envelopes and fingerprints only",
    )
    diff_p.add_argument("--output", default=None, help="Write formatted diff to file")

    scrub_p = sub.add_parser("scrub", help="Scrub secrets and PII from a Cassette v1 file")
    scrub_p.add_argument("file", help="Path to cassette JSON file")
    scrub_p.add_argument("--write", action="store_true", help="Overwrite file in place")
    scrub_p.add_argument("--format", choices=("pretty", "json"), default="pretty")
    scrub_p.add_argument("--json", action="store_true", help="Alias for --format json")

    export_p = sub.add_parser("export", help="Export a Report v1 JSON file to SARIF/Markdown/JSON")
    export_p.add_argument("file", help="Path to report JSON file")
    export_p.add_argument(
        "--format",
        choices=("sarif", "markdown", "json"),
        default="sarif",
    )
    export_p.add_argument("--json", action="store_true", help="Alias for --format json")
    export_p.add_argument("--output", default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.command is None:
            parser.print_help()
            return 0
        if args.command == "init":
            return _handle_init(args)
        if args.command == "run":
            return _handle_run(args)
        if args.command == "inspect":
            return _handle_inspect(args)
        if args.command == "diff":
            return _handle_diff(args)
        if args.command == "scrub":
            return _handle_scrub(args)
        if args.command == "export":
            return _handle_export(args)
        raise EvalVCRCLIError(f"Unknown command: {args.command}")
    except EvalVCRCLIError as exc:
        sys.stderr.write(f"evalvcr: {exc}\n")
        return 2
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code


if __name__ == "__main__":
    sys.exit(main())
