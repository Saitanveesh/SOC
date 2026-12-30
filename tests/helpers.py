"""Shared test helpers: path setup and loading committed examples."""

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def load_json(relative_path):
    return json.loads((ROOT / relative_path).read_text(encoding="utf-8"))


def fictional_config():
    return load_json("config/lab.fictional.example.json")


def mutated_config(mutator):
    config = copy.deepcopy(fictional_config())
    mutator(config)
    return config
