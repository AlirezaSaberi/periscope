"""Load scenario cells from the YAML contract.

Stdlib-only: uses PyYAML if it happens to be importable, otherwise shells out to
Ruby (which ships YAML on macOS and works offline). The scenarios file stays the
single authored source of truth either way.
"""
import json
import subprocess


def load_scenarios(path: str) -> list[dict]:
    data = _load_yaml(path)
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list):
        raise ValueError(f"{path}: expected a top-level 'scenarios' list")
    return scenarios


def get_cell(cells: list[dict], cell_id: str) -> dict:
    for cell in cells:
        if cell.get("id") == cell_id:
            return cell
    raise KeyError(f"no scenario cell with id {cell_id!r}")


def _load_yaml(path: str) -> dict:
    try:
        import yaml  # type: ignore
        with open(path) as f:
            return yaml.safe_load(f)
    except ImportError:
        return _load_yaml_via_ruby(path)


def _load_yaml_via_ruby(path: str) -> dict:
    script = "require 'yaml'; require 'json'; puts JSON.generate(YAML.load_file(ARGV[0]))"
    try:
        out = subprocess.run(
            ["ruby", "-e", script, path],
            capture_output=True, text=True, check=True,
        ).stdout
    except FileNotFoundError as e:
        raise RuntimeError(
            "Cannot parse YAML: neither PyYAML nor Ruby is available. "
            "Install pyyaml, or install Ruby."
        ) from e
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Ruby failed to parse {path}: {e.stderr}") from e
    return json.loads(out)
