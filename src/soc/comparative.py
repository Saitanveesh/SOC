"""Comparative methodology: conventional SIEM vs unified framework.

This module defines the comparison and checks that it is fair. It
records no results and invents none: every function returns a plan,
a definition, or a check over records the caller supplied.

The two configurations under comparison:

- **Configuration A -- conventional SIEM.** Monitoring and telemetry
  collection, detection rules, correlation, alerts, and manual
  analyst response. This is a complete, standard baseline, not a
  weakened one.
- **Configuration B -- unified framework.** Everything in A, with
  the *same* monitoring, telemetry, and detection rules, plus
  integrated validation, infrastructure-aware analysis, the digital
  twin, attack reconstruction, evidence-linked investigation,
  adaptive recommendations, and authorized response with retest.

Fairness rules enforced or flagged by :func:`check_fairness`:

- Both configurations run on the same dataset (same dataset hash),
  the same detection rules (same rules hash), the same
  infrastructure (same infrastructure identifier), and the same
  telemetry (same telemetry identifiers).
- The shared components are present in both configurations.
- Configuration A is not weakened: if A is missing standard
  monitoring, correlation, alerts, or manual response, that is
  flagged as baseline weakening, because beating a weakened
  baseline would prove nothing.
- Trials are paired by scenario and repetition, analysts are
  counterbalanced (half work A-then-B, half B-then-A), and
  controlled variables are recorded so deviations can be flagged.

Ablation variants of B (twin off, evidence analysis off, adaptive
recommendations off) let a study ask which added component carries
any measured difference, instead of crediting the whole framework.

Hashes and the lab/synthetic label follow ``research_metrics``:
a dataset is pinned by ``dataset_hash`` and results must carry a
``data_kind`` of ``"lab"`` or ``"synthetic"``. Standard library
only, offline. All returned values are plain JSON-serializable
dicts, lists, strings, numbers, booleans, and ``None``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
from typing import Any

from .research_metrics import dataset_hash, require_data_kind

__all__ = [
    "SHARED_COMPONENTS",
    "B_ONLY_COMPONENTS",
    "STANDARD_BASELINE_COMPONENTS",
    "CONTROLLED_VARIABLES",
    "ABLATION_VARIANTS",
    "configuration_definitions",
    "get_configuration",
    "ablation_configurations",
    "ablation_configuration",
    "baseline_weakening_check",
    "rules_hash",
    "dataset_hash",
    "check_fairness",
    "pair_trials",
    "counterbalanced_analyst_order",
    "controlled_variables_record",
    "flag_deviations",
    "repeated_trials_plan",
]

# -- component catalogue -----------------------------------------------------
#
# Component ids are stable machine names; labels are simple English
# for reports. "shared" components must be identical in A and B so
# that any measured difference comes from the added components,
# not from better telemetry or better rules on one side.

SHARED_COMPONENTS = (
    {
        "component_id": "monitoring_telemetry",
        "label": "Monitoring and telemetry collection",
        "description": "The same sensors and log sources collect "
                       "the same telemetry in both configurations.",
        "shared": True,
    },
    {
        "component_id": "detection_rules",
        "label": "Detection rules",
        "description": "The same versioned detection rules run in "
                       "both configurations (same rules hash).",
        "shared": True,
    },
    {
        "component_id": "correlation",
        "label": "Correlation",
        "description": "Standard event correlation linking related "
                       "events into incidents.",
        "shared": True,
    },
    {
        "component_id": "alerts",
        "label": "Alerts and alert triage",
        "description": "Alerts are raised and triaged the standard "
                       "way in both configurations.",
        "shared": True,
    },
    {
        "component_id": "manual_response",
        "label": "Manual analyst response",
        "description": "An analyst can always respond manually; "
                       "this is never removed from the baseline.",
        "shared": True,
    },
)

# The standard capabilities a conventional SIEM baseline must keep.
# Removing any of these from A is baseline weakening.
STANDARD_BASELINE_COMPONENTS = tuple(
    component["component_id"] for component in SHARED_COMPONENTS
)

B_ONLY_COMPONENTS = (
    {
        "component_id": "integrated_validation",
        "label": "Integrated validation",
        "description": "Approved validation checks run as part of "
                       "the framework and feed detection review.",
        "shared": False,
    },
    {
        "component_id": "infrastructure_aware_analysis",
        "label": "Infrastructure-aware analysis",
        "description": "Analysis that knows the asset roles and "
                       "layout of the monitored infrastructure.",
        "shared": False,
    },
    {
        "component_id": "digital_twin",
        "label": "Digital twin",
        "description": "A live model of asset roles, state, and "
                       "connections kept in step with telemetry.",
        "shared": False,
    },
    {
        "component_id": "attack_reconstruction",
        "label": "Attack reconstruction",
        "description": "Rebuilding the likely attack path from "
                       "stored evidence, labelled inferred or "
                       "observed, never confirmed by itself.",
        "shared": False,
    },
    {
        "component_id": "evidence_linked_investigation",
        "label": "Evidence-linked investigation",
        "description": "Investigation views where every claim "
                       "links back to the evidence records "
                       "behind it.",
        "shared": False,
    },
    {
        "component_id": "adaptive_recommendations",
        "label": "Adaptive recommendations",
        "description": "Defensive next-step recommendations that "
                       "adapt to coverage gaps and open incidents.",
        "shared": False,
    },
    {
        "component_id": "authorized_response_retest",
        "label": "Authorized response and retest",
        "description": "Defensive actions taken only with human "
                       "authorization, followed by a retest to "
                       "check the fix worked.",
        "shared": False,
    },
)

_COMPONENT_BY_ID = {
    component["component_id"]: component
    for component in (*SHARED_COMPONENTS, *B_ONLY_COMPONENTS)
}

# Ablation variant id -> (component switched off, plain purpose).
ABLATION_VARIANTS = {
    "B_no_twin": (
        "digital_twin",
        "Configuration B with the digital twin switched off, to "
        "measure what the twin itself contributes.",
    ),
    "B_no_evidence_analysis": (
        "evidence_linked_investigation",
        "Configuration B with evidence-linked investigation "
        "switched off, to measure what evidence-linked analysis "
        "itself contributes. Attack reconstruction stays on.",
    ),
    "B_no_adaptive": (
        "adaptive_recommendations",
        "Configuration B with adaptive recommendations switched "
        "off, to measure what the recommendations themselves "
        "contribute.",
    ),
}

# Variables that must stay the same across compared trials, with
# simple English labels. A value of None means "not recorded yet",
# which is reported, never silently treated as controlled.
CONTROLLED_VARIABLES = (
    ("dataset_hash", "Dataset (pinned by hash)"),
    ("rules_hash", "Detection rules (pinned by hash)"),
    ("infrastructure_id", "Infrastructure identifier"),
    ("telemetry_ids", "Telemetry sources"),
    ("analyst_instructions", "Instructions given to analysts"),
    ("time_limit_seconds", "Time limit per trial (seconds)"),
    ("environment_reset", "Environment reset between trials"),
    ("scoring_rubric", "Scoring rubric version"),
    ("software_version", "Software version under test"),
)


# -- small validation helpers -------------------------------------------------


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


def _seed(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("seed must be a whole number")
    return value


def _check_hash(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(
            char not in "0123456789abcdef" for char in value.lower()):
        raise ValueError(f"{field} must be a 64-character hex SHA-256")
    return value.lower()


def _component_ids(value: Any) -> list[str]:
    """Component ids from a list of ids or component objects."""
    ids: list[str] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, str) and item.strip():
                ids.append(item.strip())
            elif isinstance(item, dict):
                component_id = item.get("component_id") or item.get("id")
                if isinstance(component_id, str) and component_id.strip():
                    ids.append(component_id.strip())
    return ids


def _components(ids: list[str]) -> list[dict]:
    """Full component objects for known ids, plain stubs otherwise."""
    result = []
    for component_id in ids:
        known = _COMPONENT_BY_ID.get(component_id)
        result.append(copy.deepcopy(known) if known else {
            "component_id": component_id,
            "label": component_id.replace("_", " "),
            "description": "Component not in the standard catalogue.",
            "shared": False,
        })
    return result


# -- configuration definitions ------------------------------------------------


def _configuration(configuration_id: str, label: str, description: str,
                   component_ids: list[str],
                   disabled_ids: list[str] | None = None,
                   based_on: str | None = None) -> dict:
    disabled_ids = disabled_ids or []
    return {
        "configuration_id": configuration_id,
        "label": label,
        "description": description,
        "based_on": based_on,
        "components": _components(component_ids),
        "component_ids": list(component_ids),
        "shared_component_ids": [
            component_id for component_id in component_ids
            if component_id in STANDARD_BASELINE_COMPONENTS
        ],
        "added_component_ids": [
            component_id for component_id in component_ids
            if component_id not in STANDARD_BASELINE_COMPONENTS
        ],
        "disabled_component_ids": list(disabled_ids),
        "disabled_components": _components(disabled_ids),
    }


def configuration_definitions() -> dict:
    """Definitions of Configuration A and Configuration B as data.

    The shared components are listed once and appear in both
    configurations, so the equivalence of monitoring, telemetry,
    and rules is explicit in the data, not just in prose.
    """
    shared_ids = list(STANDARD_BASELINE_COMPONENTS)
    added_ids = [c["component_id"] for c in B_ONLY_COMPONENTS]
    config_a = _configuration(
        "A",
        "Configuration A: conventional SIEM",
        "Standard monitoring, detection rules, correlation, "
        "alerts, and manual analyst response. A complete "
        "conventional baseline.",
        shared_ids,
    )
    config_b = _configuration(
        "B",
        "Configuration B: unified framework",
        "Everything in Configuration A, with the same monitoring, "
        "telemetry, and detection rules, plus integrated "
        "validation, infrastructure-aware analysis, digital twin, "
        "attack reconstruction, evidence-linked investigation, "
        "adaptive recommendations, and authorized response with "
        "retest.",
        shared_ids + added_ids,
    )
    return {
        "configurations": {"A": config_a, "B": config_b},
        "shared_components": copy.deepcopy(list(SHARED_COMPONENTS)),
        "shared_component_ids": shared_ids,
        "b_only_components": copy.deepcopy(list(B_ONLY_COMPONENTS)),
        "b_only_component_ids": added_ids,
        "fairness_note": (
            "Monitoring, telemetry, detection rules, correlation, "
            "alerts, and manual response are identical in A and B. "
            "Only the listed B-only components differ, so a "
            "measured difference can be credited to them, not to "
            "better data or better rules on one side."
        ),
    }


def ablation_configuration(variant_id: str) -> dict:
    """One ablation variant of B with a single component off."""
    variant_id = _text(variant_id, "variant_id")
    if variant_id not in ABLATION_VARIANTS:
        raise ValueError(
            f"unknown ablation variant {variant_id!r}; expected one "
            f"of {sorted(ABLATION_VARIANTS)}")
    disabled_id, purpose = ABLATION_VARIANTS[variant_id]
    shared_ids = list(STANDARD_BASELINE_COMPONENTS)
    added_ids = [c["component_id"] for c in B_ONLY_COMPONENTS
                 if c["component_id"] != disabled_id]
    config = _configuration(
        variant_id,
        f"Configuration {variant_id.replace('_', ' ')} (ablation)",
        purpose,
        shared_ids + added_ids,
        disabled_ids=[disabled_id],
        based_on="B",
    )
    config["purpose"] = purpose
    config["ablation_note"] = (
        "All shared components stay on and identical to A and B; "
        "exactly one B-only component is switched off.")
    return config


def ablation_configurations() -> dict:
    """All ablation variants of B, keyed by variant id."""
    return {
        "variants": {
            variant_id: ablation_configuration(variant_id)
            for variant_id in ABLATION_VARIANTS
        },
        "variant_ids": list(ABLATION_VARIANTS),
        "note": (
            "Compare each variant against full Configuration B on "
            "the same dataset, rules, infrastructure, and "
            "telemetry to measure one component at a time."),
    }


def get_configuration(configuration_id: str) -> dict:
    """Definition for "A", "B", or an ablation variant id."""
    configuration_id = _text(configuration_id, "configuration_id")
    if configuration_id in ("A", "B"):
        return configuration_definitions()["configurations"][
            configuration_id]
    if configuration_id in ABLATION_VARIANTS:
        return ablation_configuration(configuration_id)
    raise ValueError(
        f"unknown configuration {configuration_id!r}; expected 'A', "
        f"'B', or one of {sorted(ABLATION_VARIANTS)}")


def _known_configuration_ids() -> list[str]:
    return ["A", "B", *ABLATION_VARIANTS]


# -- baseline weakening -------------------------------------------------------


def baseline_weakening_check(configuration: Any) -> dict:
    """Flag a Configuration A that is weaker than a standard SIEM.

    ``configuration`` is a configuration definition dict (as from
    :func:`get_configuration`, possibly edited by the caller) or a
    plain list of component ids. Missing standard monitoring,
    correlation, alerts, or manual response means the baseline was
    weakened and any A-vs-B difference would be meaningless.
    """
    if isinstance(configuration, dict):
        component_ids = _component_ids(
            configuration.get("components")
            or configuration.get("component_ids"))
        configuration_id = configuration.get("configuration_id")
    elif isinstance(configuration, (list, tuple)):
        component_ids = _component_ids(configuration)
        configuration_id = None
    else:
        raise ValueError(
            "configuration must be a configuration object or a "
            "list of component ids")
    missing = [component_id
               for component_id in STANDARD_BASELINE_COMPONENTS
               if component_id not in component_ids]
    flags = []
    for component_id in missing:
        label = _COMPONENT_BY_ID[component_id]["label"]
        flags.append({
            "flag": "baseline_weakening",
            "component_id": component_id,
            "reason": (
                f"Configuration A is missing standard capability "
                f"'{label}'. A conventional SIEM baseline must keep "
                f"it; removing it weakens the baseline and makes "
                f"the comparison unfair."),
        })
    return {
        "configuration_id": configuration_id,
        "weakened": bool(missing),
        "missing_standard_components": missing,
        "missing_standard_labels": [
            _COMPONENT_BY_ID[c]["label"] for c in missing],
        "present_component_ids": component_ids,
        "flags": flags,
        "label": (
            "Baseline weakened: standard capability missing"
            if missing else
            "Baseline intact: all standard capabilities present"),
    }


# -- rules hash ---------------------------------------------------------------


def rules_hash(rules: Any) -> str:
    """SHA-256 pinning a versioned detection rule set.

    ``rules`` is a non-empty list of ``{"rule_id", "version"}``
    references, the same shape ``research_metrics.experiment_config``
    requires. Order does not matter; any rule or version change
    changes the hash, so A and B can prove they ran the same rules.
    """
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValueError(
            "rules must be a non-empty list of versioned references "
            "{rule_id, version}")
    refs = []
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValueError(
                f"rules[{index}] must be {{rule_id, version}}; a bare "
                "rule id cannot pin a rule set")
        rule_id = rule.get("rule_id") or rule.get("id")
        version = rule.get("version")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"rules[{index}] needs a rule_id")
        if version is None or (isinstance(version, str)
                               and not version.strip()):
            raise ValueError(f"rules[{index}] ({rule_id!r}) needs a version")
        if rule_id.strip() in seen:
            raise ValueError(f"rule {rule_id!r} is referenced twice")
        seen.add(rule_id.strip())
        refs.append({"rule_id": rule_id.strip(), "version": version})
    canonical = json.dumps(sorted(refs, key=lambda r: r["rule_id"]),
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# -- trial records ------------------------------------------------------------
#
# A trial record is a plain dict supplied by the caller, for example:
#
#     {"trial_id": "T-1", "configuration_id": "A",
#      "scenario_id": "SC-1", "repetition": 1, "analyst_id": "AN-1",
#      "dataset_hash": "<sha256>", "rules_hash": "<sha256>",
#      "infrastructure_id": "PTI-01",
#      "telemetry_ids": ["wazuh", "suricata"],
#      "data_kind": "synthetic",
#      "configuration": {...optional edited definition...},
#      "controlled_variables": {...optional observed values...}}
#
# Nothing here runs a trial; these functions only check records.


def _trials(value: Any) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("trials must be a list of trial records")
    trials = list(value)
    for index, trial in enumerate(trials):
        if not isinstance(trial, dict):
            raise ValueError(f"trials[{index}] must be an object")
    return trials


def _trial_configuration_id(trial: dict) -> str | None:
    configuration_id = trial.get("configuration_id") \
        or trial.get("configuration")
    if isinstance(configuration_id, dict):
        configuration_id = configuration_id.get("configuration_id")
    if isinstance(configuration_id, str) and configuration_id.strip():
        return configuration_id.strip()
    return None


def _trial_component_ids(trial: dict) -> list[str] | None:
    """Component ids a trial actually ran, or None if unknowable.

    An explicit ``configuration`` object or ``components`` list on
    the trial wins over the canonical definition, so an edited
    (for example weakened) baseline is checked as supplied.
    """
    configuration = trial.get("configuration")
    if isinstance(configuration, dict):
        ids = _component_ids(configuration.get("components")
                             or configuration.get("component_ids"))
        if ids:
            return ids
    ids = _component_ids(trial.get("components")
                         or trial.get("component_ids"))
    if ids:
        return ids
    configuration_id = _trial_configuration_id(trial)
    if configuration_id in _known_configuration_ids():
        return get_configuration(configuration_id)["component_ids"]
    return None


def _telemetry_ids(trial: dict) -> list[str] | None:
    value = trial.get("telemetry_ids", trial.get("telemetry_id"))
    if value is None:
        controlled = trial.get("controlled_variables")
        if isinstance(controlled, dict):
            value = controlled.get("telemetry_ids",
                                   controlled.get("telemetry_id"))
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    if isinstance(value, (list, tuple)):
        ids = sorted({item.strip() for item in value
                      if isinstance(item, str) and item.strip()})
        return ids or None
    return None


def _trial_field(trial: dict, field: str) -> Any:
    if trial.get(field) is not None:
        return trial[field]
    controlled = trial.get("controlled_variables")
    if isinstance(controlled, dict):
        return controlled.get(field)
    return None


def pair_trials(trials: Any, *, left_configuration: str = "A",
                right_configuration: str = "B") -> dict:
    """Pair trials by scenario and repetition.

    A complete pair has exactly one ``left_configuration`` trial
    and one ``right_configuration`` trial for the same
    ``scenario_id`` and ``repetition`` (and the same analyst,
    when an analyst is recorded, since each analyst's two runs
    are the matched pair). Incomplete pairs and
    duplicates are listed with reasons, never silently dropped.
    Use ``left_configuration="B"`` with an ablation variant as the
    right side to pair an ablation study.
    """
    left = _text(left_configuration, "left_configuration")
    right = _text(right_configuration, "right_configuration")
    if left == right:
        raise ValueError("left and right configurations must differ")
    groups: dict[tuple, dict[str, list[dict]]] = {}
    problems: list[dict] = []
    for index, trial in enumerate(_trials(trials)):
        configuration_id = _trial_configuration_id(trial)
        if configuration_id not in (left, right):
            continue
        scenario_id = trial.get("scenario_id")
        repetition = trial.get("repetition")
        if not isinstance(scenario_id, str) or not scenario_id.strip() \
                or isinstance(repetition, bool) \
                or not isinstance(repetition, int) or repetition < 1:
            problems.append({
                "trial_id": trial.get("trial_id"),
                "reason": (
                    f"trials[{index}] cannot be paired: it needs a "
                    "scenario_id and a repetition of 1 or more"),
            })
            continue
        analyst_id = trial.get("analyst_id")
        analyst_id = analyst_id.strip() if isinstance(
            analyst_id, str) and analyst_id.strip() else None
        key = (scenario_id.strip(), repetition, analyst_id)
        groups.setdefault(key, {left: [], right: []})[
            configuration_id].append(trial)

    pairs = []
    for (scenario_id, repetition, analyst_id), sides in sorted(
            groups.items(), key=lambda item: (
                item[0][0], item[0][1], item[0][2] or "")):
        reasons = []
        for side in (left, right):
            count = len(sides[side])
            if count == 0:
                reasons.append(
                    f"no Configuration {side} trial for this "
                    "scenario and repetition")
            elif count > 1:
                reasons.append(
                    f"{count} Configuration {side} trials for this "
                    "scenario and repetition; exactly one is needed "
                    "for a clean pair")
        complete = not reasons
        pairs.append({
            "pair_id": f"{scenario_id}-r{repetition}" + (
                f"-{analyst_id}" if analyst_id else ""),
            "scenario_id": scenario_id,
            "repetition": repetition,
            "analyst_id": analyst_id,
            "left_configuration": left,
            "right_configuration": right,
            "left_trial_ids": [t.get("trial_id") for t in sides[left]],
            "right_trial_ids": [t.get("trial_id") for t in sides[right]],
            "complete": complete,
            "label": ("Complete pair" if complete
                      else "Incomplete pair"),
            "reasons": reasons,
        })
    complete_pairs = [pair for pair in pairs if pair["complete"]]
    return {
        "left_configuration": left,
        "right_configuration": right,
        "pairs": pairs,
        "pair_count": len(pairs),
        "complete_pair_count": len(complete_pairs),
        "incomplete_pairs": [p for p in pairs if not p["complete"]],
        "problems": problems,
        "all_paired": bool(pairs) and len(complete_pairs) == len(pairs)
        and not problems,
        "note": (
            "Trials are paired by scenario and repetition so each "
            "configuration faces exactly the same work."),
    }


# -- fairness checks ----------------------------------------------------------


def check_fairness(trials: Any, *,
                   left_configuration: str = "A",
                   right_configuration: str = "B",
                   expected_dataset_hash: str | None = None,
                   expected_rules_hash: str | None = None,
                   expected_infrastructure_id: str | None = None,
                   expected_telemetry_ids: Any = None,
                   strict: bool = False) -> dict:
    """Check that compared trials were run fairly.

    Every check is reported with a plain reason. With
    ``strict=True`` any failed check raises ``ValueError`` instead
    (enforced); otherwise failures are flagged in the result.
    Expected identifiers, when supplied, must also match.
    """
    left = _text(left_configuration, "left_configuration")
    right = _text(right_configuration, "right_configuration")
    rows = [trial for trial in _trials(trials)
            if _trial_configuration_id(trial) in (left, right)]
    checks: list[dict] = []

    def record(check: str, label: str, passed: bool, reason: str,
               **extra: Any) -> None:
        checks.append({"check": check, "label": label,
                       "passed": bool(passed), "reason": reason,
                       **extra})

    left_trials = [t for t in rows
                   if _trial_configuration_id(t) == left]
    right_trials = [t for t in rows
                    if _trial_configuration_id(t) == right]
    record(
        "both_configurations_present",
        "Both configurations have trials",
        bool(left_trials) and bool(right_trials),
        f"{len(left_trials)} Configuration {left} trial(s) and "
        f"{len(right_trials)} Configuration {right} trial(s) "
        "supplied"
        + ("" if left_trials and right_trials else
           "; both sides are needed for a comparison"),
        left_trial_count=len(left_trials),
        right_trial_count=len(right_trials),
    )

    trial_ids = [t.get("trial_id") for t in rows
                 if isinstance(t.get("trial_id"), str)]
    duplicates = sorted({tid for tid in trial_ids
                         if trial_ids.count(tid) > 1})
    record(
        "unique_trial_ids", "Trial identifiers are unique",
        not duplicates,
        ("no duplicate trial identifiers" if not duplicates else
         f"duplicate trial identifier(s): {', '.join(duplicates)}"),
        duplicate_trial_ids=duplicates,
    )

    def same_value_check(check: str, label: str, values: list,
                         expected: Any, what: str) -> None:
        missing = sum(1 for value in values if value is None)
        distinct = sorted({json.dumps(value, sort_keys=True)
                           for value in values if value is not None})
        invalid = [v for v in values if isinstance(v, str)
                   and v.startswith("invalid:")]
        passed = bool(values) and missing == 0 and len(distinct) == 1 \
            and not invalid
        reason = f"all trials share the same {what}"
        if invalid:
            reason = (f"{len(invalid)} trial(s) record an invalid "
                      f"{what} (not a SHA-256 hash)")
        if not values:
            passed, reason = False, f"no trials supplied to check {what}"
        elif invalid:
            pass
        elif missing:
            reason = (f"{missing} trial(s) do not record {what}, so "
                      "sameness cannot be shown")
        elif len(distinct) > 1:
            reason = (f"trials record different {what} values: "
                      + ", ".join(distinct))
        if passed and expected is not None:
            expected_json = json.dumps(expected, sort_keys=True)
            if distinct != [expected_json]:
                passed = False
                reason = (f"trials share {what} {distinct[0]}, which "
                          f"does not match the expected "
                          f"{expected_json}")
        record(check, label, passed, reason,
               values=[json.loads(value) for value in distinct],
               missing_count=missing)

    def hash_values(field: str) -> list:
        values = []
        for trial in rows:
            value = _trial_field(trial, field)
            if isinstance(value, str) and value.strip():
                try:
                    values.append(_check_hash(value, field))
                except ValueError:
                    values.append(f"invalid:{value.strip()}")
            else:
                values.append(None)
        return values

    expected_dataset = (_check_hash(expected_dataset_hash,
                                    "expected_dataset_hash")
                        if expected_dataset_hash is not None else None)
    expected_rules = (_check_hash(expected_rules_hash,
                                  "expected_rules_hash")
                      if expected_rules_hash is not None else None)
    same_value_check(
        "same_dataset_hash", "Same dataset in both configurations",
        hash_values("dataset_hash"), expected_dataset,
        "dataset hash")
    same_value_check(
        "same_rules_hash",
        "Same detection rules in both configurations",
        hash_values("rules_hash"), expected_rules, "rules hash")
    infrastructure = [
        value.strip() if isinstance(value, str) and value.strip()
        else None
        for value in (_trial_field(t, "infrastructure_id") for t in rows)
    ]
    same_value_check(
        "same_infrastructure",
        "Same infrastructure in both configurations",
        infrastructure,
        expected_infrastructure_id.strip()
        if isinstance(expected_infrastructure_id, str)
        and expected_infrastructure_id.strip() else None,
        "infrastructure identifier")
    expected_telemetry = None
    if expected_telemetry_ids is not None:
        expected_telemetry = _telemetry_ids(
            {"telemetry_ids": expected_telemetry_ids})
        if expected_telemetry is None:
            raise ValueError(
                "expected_telemetry_ids must name at least one "
                "telemetry source")
    same_value_check(
        "same_telemetry", "Same telemetry in both configurations",
        [_telemetry_ids(t) for t in rows], expected_telemetry,
        "telemetry identifiers")

    data_kinds = [t.get("data_kind") for t in rows
                  if t.get("data_kind") is not None]
    invalid_kinds = [kind for kind in data_kinds
                     if kind not in ("lab", "synthetic")]
    mixed = len(set(data_kinds)) > 1
    unlabelled = len(rows) - len(data_kinds)
    record(
        "single_data_kind", "Lab and synthetic data are not mixed",
        bool(rows) and not invalid_kinds and not mixed
        and unlabelled == 0,
        ("all trials are labelled with one data kind"
         if rows and not invalid_kinds and not mixed
         and unlabelled == 0 else
         f"{unlabelled} trial(s) have no data_kind label; label "
         "every trial 'lab' or 'synthetic' before comparing"
         if unlabelled and not invalid_kinds and not mixed else
         "trials mix or mislabel data kinds "
         f"({sorted({str(k) for k in data_kinds})}); lab and "
         "synthetic results must never be compared as one set"),
        data_kinds=sorted({str(k) for k in data_kinds}),
    )

    # Shared components present on both sides, as actually supplied.
    shared_missing: list[dict] = []
    unknown_components: list[dict] = []
    for trial in rows:
        component_ids = _trial_component_ids(trial)
        if component_ids is None:
            unknown_components.append({
                "trial_id": trial.get("trial_id"),
                "configuration_id": _trial_configuration_id(trial),
                "reason": "trial does not state its components and "
                          "its configuration is not a known "
                          "definition, so shared components cannot "
                          "be checked",
            })
            continue
        for component_id in STANDARD_BASELINE_COMPONENTS:
            if component_id not in component_ids:
                shared_missing.append({
                    "trial_id": trial.get("trial_id"),
                    "configuration_id": _trial_configuration_id(trial),
                    "component_id": component_id,
                    "label": _COMPONENT_BY_ID[component_id]["label"],
                })
    record(
        "shared_components_present",
        "Shared components present in both configurations",
        bool(rows) and not shared_missing and not unknown_components,
        ("monitoring, telemetry, rules, correlation, alerts, and "
         "manual response are present in every trial"
         if rows and not shared_missing and not unknown_components
         else "some trials are missing shared components or do not "
              "state their components; see details"),
        missing=shared_missing,
        unknown=unknown_components,
    )

    # Baseline weakening: only meaningful when A is one side.
    weakening_flags: list[dict] = []
    if left == "A" or right == "A":
        for trial in rows:
            if _trial_configuration_id(trial) != "A":
                continue
            component_ids = _trial_component_ids(trial)
            if component_ids is None:
                continue
            result = baseline_weakening_check(component_ids)
            for flag in result["flags"]:
                weakening_flags.append(
                    {"trial_id": trial.get("trial_id"), **flag})
    record(
        "baseline_not_weakened",
        "Configuration A keeps standard SIEM capabilities",
        not weakening_flags,
        ("Configuration A keeps standard monitoring, correlation, "
         "alerts, and manual response"
         if not weakening_flags else
         "Configuration A is missing standard capability; beating "
         "a weakened baseline would prove nothing"),
        flags=weakening_flags,
    )

    # A must not quietly contain B-only components either.
    contamination: list[dict] = []
    if left == "A" or right == "A":
        b_only_ids = {c["component_id"] for c in B_ONLY_COMPONENTS}
        for trial in rows:
            if _trial_configuration_id(trial) != "A":
                continue
            component_ids = _trial_component_ids(trial) or []
            extra = sorted(b_only_ids & set(component_ids))
            if extra:
                contamination.append({
                    "trial_id": trial.get("trial_id"),
                    "component_ids": extra,
                    "reason": "Configuration A contains B-only "
                              "component(s); the baseline is then "
                              "not a conventional SIEM",
                })
    record(
        "baseline_not_contaminated",
        "Configuration A has no B-only components",
        not contamination,
        ("Configuration A contains no B-only components"
         if not contamination else
         "Configuration A contains B-only components; see details"),
        flags=contamination,
    )

    pairing = pair_trials(rows, left_configuration=left,
                          right_configuration=right)
    record(
        "trials_paired",
        "Trials paired by scenario and repetition",
        pairing["all_paired"],
        (f"{pairing['complete_pair_count']} complete pair(s), "
         "each scenario and repetition run under both "
         "configurations"
         if pairing["all_paired"] else
         "some scenario/repetition combinations lack a matching "
         "trial on the other side, or are duplicated"),
        complete_pair_count=pairing["complete_pair_count"],
        pair_count=pairing["pair_count"],
    )

    fair = all(check["passed"] for check in checks)
    flags = [{"check": check["check"], "label": check["label"],
              "reason": check["reason"]}
             for check in checks if not check["passed"]]
    result = {
        "fair": fair,
        "label": ("Fair comparison" if fair
                  else "Comparison is not fair yet"),
        "left_configuration": left,
        "right_configuration": right,
        "trial_count": len(rows),
        "checks": checks,
        "flags": flags,
        "pairing": pairing,
        "note": (
            "Fair means both configurations faced the same dataset, "
            "rules, infrastructure, and telemetry, with the shared "
            "components present and the baseline intact. It says "
            "nothing about which configuration performed better; "
            "no results are recorded here."),
    }
    if strict and not fair:
        raise ValueError(
            "unfair comparison: "
            + "; ".join(flag["reason"] for flag in flags))
    return result


# -- counterbalanced analyst order --------------------------------------------


def counterbalanced_analyst_order(analysts: Any, *,
                                  seed: int = 0) -> dict:
    """Assign analysts to A-then-B or B-then-A, balanced by seed.

    Analysts are shuffled with the given seed (same seed, same
    assignment) and then dealt alternately to AB and BA, so the
    two orders differ by at most one analyst. This stops learning
    or tiredness effects from favouring whichever configuration
    everyone happened to use second.
    """
    seed = _seed(seed)
    if not isinstance(analysts, (list, tuple)) or not analysts:
        raise ValueError("analysts must be a non-empty list of ids")
    analyst_ids = [_text(analyst, "analyst_id") for analyst in analysts]
    if len(set(analyst_ids)) != len(analyst_ids):
        raise ValueError("analyst identifiers must be unique")
    shuffled = list(analyst_ids)
    random.Random(seed).shuffle(shuffled)
    assignments = []
    for index, analyst_id in enumerate(shuffled):
        order = ["A", "B"] if index % 2 == 0 else ["B", "A"]
        assignments.append({
            "analyst_id": analyst_id,
            "order": order,
            "order_label": " then ".join(
                f"Configuration {side}" for side in order),
            "order_code": "".join(order),
        })
    ab_count = sum(1 for a in assignments if a["order_code"] == "AB")
    ba_count = len(assignments) - ab_count
    return {
        "seed": seed,
        "assignments": assignments,
        "ab_count": ab_count,
        "ba_count": ba_count,
        "balanced": abs(ab_count - ba_count) <= 1,
        "label": "Counterbalanced analyst order (AB / BA)",
        "note": (
            "Half the analysts use Configuration A first and half "
            "use Configuration B first (within one analyst when "
            "the count is odd), assigned deterministically from "
            "the seed so the plan can be reproduced."),
    }


# -- controlled variables and deviations --------------------------------------


def controlled_variables_record(values: Any = None) -> dict:
    """Record the controlled variables for a comparison.

    ``values`` maps variable names to the values held constant.
    Variables with no recorded value are listed as not controlled
    yet; unknown variable names are kept but marked as extra, so
    nothing supplied is silently dropped.
    """
    if values is not None and not isinstance(values, dict):
        raise ValueError("values must be an object of variable values")
    supplied = dict(values or {})
    try:
        json.dumps(supplied, sort_keys=True)
    except (TypeError, ValueError):
        raise ValueError(
            "controlled variable values must be JSON-serializable"
        ) from None
    variables: dict[str, dict] = {}
    for name, label in CONTROLLED_VARIABLES:
        value = supplied.get(name)
        if name == "telemetry_ids" and value is not None:
            value = _telemetry_ids({"telemetry_ids": value})
        variables[name] = {
            "label": label,
            "value": value,
            "controlled": value is not None,
        }
    extra = {name: value for name, value in supplied.items()
             if name not in variables}
    uncontrolled = [name for name, entry in variables.items()
                    if not entry["controlled"]]
    return {
        "variables": variables,
        "extra_variables": extra,
        "uncontrolled": uncontrolled,
        "all_controlled": not uncontrolled,
        "label": ("All controlled variables recorded"
                  if not uncontrolled else
                  "Some controlled variables are not recorded yet"),
        "note": (
            "A variable with no recorded value is not controlled; "
            "record it before trials run, or report it as a "
            "limitation."),
    }


def flag_deviations(expected: Any, trials: Any) -> dict:
    """Flag trials whose controlled variables differ from the plan.

    ``expected`` is a values dict or a
    :func:`controlled_variables_record` result. Each trial's
    observed values come from its ``controlled_variables`` object
    and/or top-level fields of the same name. A missing observed
    value is flagged too: unrecorded is not the same as unchanged.
    """
    if isinstance(expected, dict) and isinstance(
            expected.get("variables"), dict):
        expected_values = {
            name: entry.get("value")
            for name, entry in expected["variables"].items()
            if isinstance(entry, dict)
        }
        expected_values.update(expected.get("extra_variables") or {})
    elif isinstance(expected, dict):
        expected_values = dict(expected)
    else:
        raise ValueError(
            "expected must be a values object or a controlled "
            "variables record")
    labels = dict(CONTROLLED_VARIABLES)
    deviations: list[dict] = []
    uncontrolled = [name for name, value in expected_values.items()
                    if value is None]
    checked = 0
    for trial in _trials(trials):
        checked += 1
        for name, expected_value in sorted(expected_values.items()):
            if expected_value is None:
                continue
            if name == "telemetry_ids":
                observed = _telemetry_ids(trial)
                wanted = _telemetry_ids(
                    {"telemetry_ids": expected_value})
            else:
                observed = _trial_field(trial, name)
                wanted = expected_value
            if observed is None:
                deviations.append({
                    "trial_id": trial.get("trial_id"),
                    "variable": name,
                    "label": labels.get(name, name.replace("_", " ")),
                    "expected": wanted,
                    "observed": None,
                    "reason": (
                        f"trial does not record '{name}', so it "
                        "cannot be shown to match the plan"),
                })
            elif observed != wanted:
                deviations.append({
                    "trial_id": trial.get("trial_id"),
                    "variable": name,
                    "label": labels.get(name, name.replace("_", " ")),
                    "expected": wanted,
                    "observed": observed,
                    "reason": (
                        f"'{name}' differs from the planned value; "
                        "this trial is not directly comparable "
                        "until the difference is explained"),
                })
    return {
        "deviations": deviations,
        "deviation_count": len(deviations),
        "trials_checked": checked,
        "uncontrolled_variables": sorted(uncontrolled),
        "no_deviations": not deviations,
        "label": ("No deviations from the controlled variables"
                  if not deviations else
                  "Deviations from the controlled variables found"),
    }


# -- repeated trials plan -----------------------------------------------------


def repeated_trials_plan(scenarios: Any, *, repetitions: int,
                         analysts: Any, seed: int = 0,
                         configurations: Any = ("A", "B"),
                         dataset_hash_value: str | None = None,
                         rules_hash_value: str | None = None,
                         infrastructure_id: str | None = None,
                         telemetry_ids: Any = None,
                         controlled_variables: Any = None,
                         data_kind: str | None = None) -> dict:
    """Plan repeated, paired, counterbalanced trials. Plan only.

    Every analyst runs every scenario under both configurations,
    ``repetitions`` times, in their counterbalanced order. Trial
    identifiers are deterministic. Identifiers that pin fairness
    (dataset hash, rules hash, infrastructure, telemetry) are
    stamped on every planned trial when supplied; when they are
    not supplied the plan says so instead of inventing them.
    No results are recorded or predicted.
    """
    seed = _seed(seed)
    if isinstance(repetitions, bool) or not isinstance(repetitions, int) \
            or repetitions < 1:
        raise ValueError("repetitions must be a whole number, 1 or more")
    if not isinstance(scenarios, (list, tuple)) or not scenarios:
        raise ValueError("scenarios must be a non-empty list")
    scenario_ids: list[str] = []
    for index, scenario in enumerate(scenarios):
        if isinstance(scenario, dict):
            scenario_id = scenario.get("scenario_id") \
                or scenario.get("id")
        else:
            scenario_id = scenario
        scenario_ids.append(_text(scenario_id,
                                  f"scenarios[{index}] scenario_id"))
    if len(set(scenario_ids)) != len(scenario_ids):
        raise ValueError("scenario identifiers must be unique")
    if not isinstance(configurations, (list, tuple)) \
            or len(configurations) != 2:
        raise ValueError(
            "configurations must name exactly two configurations "
            "to compare, for example ('A', 'B')")
    left, right = (_text(configurations[0], "configurations[0]"),
                   _text(configurations[1], "configurations[1]"))
    if left == right:
        raise ValueError("the two configurations must differ")
    for configuration_id in (left, right):
        get_configuration(configuration_id)  # raises if unknown
    kind = require_data_kind(data_kind) if data_kind is not None else None

    counterbalance = counterbalanced_analyst_order(analysts, seed=seed)
    # Analyst order is defined for A/B; map it onto the compared
    # pair so ablation plans (B vs variant) counterbalance too.
    order_by_analyst = {}
    for assignment in counterbalance["assignments"]:
        order_by_analyst[assignment["analyst_id"]] = (
            [left, right] if assignment["order_code"] == "AB"
            else [right, left])

    pinned_dataset = (_check_hash(dataset_hash_value, "dataset_hash_value")
                      if dataset_hash_value is not None else None)
    pinned_rules = (_check_hash(rules_hash_value, "rules_hash_value")
                    if rules_hash_value is not None else None)
    pinned_infrastructure = (
        infrastructure_id.strip()
        if isinstance(infrastructure_id, str)
        and infrastructure_id.strip() else None)
    pinned_telemetry = (_telemetry_ids({"telemetry_ids": telemetry_ids})
                        if telemetry_ids is not None else None)
    if telemetry_ids is not None and pinned_telemetry is None:
        raise ValueError("telemetry_ids must name at least one source")

    if controlled_variables is not None and not isinstance(
            controlled_variables, dict):
        raise ValueError("controlled_variables must be an object")
    controlled_values = dict(controlled_variables or {})
    for name, value in (("dataset_hash", pinned_dataset),
                        ("rules_hash", pinned_rules),
                        ("infrastructure_id", pinned_infrastructure),
                        ("telemetry_ids", pinned_telemetry)):
        if value is not None:
            if name in controlled_values \
                    and controlled_values[name] not in (value, None):
                raise ValueError(
                    f"controlled_variables[{name!r}] disagrees with "
                    "the pinned value supplied for the plan")
            controlled_values[name] = value
    controlled = controlled_variables_record(controlled_values)

    warnings: list[str] = []
    if repetitions == 1:
        warnings.append(
            "Only one repetition is planned. A single run cannot "
            "show whether a difference repeats; plan more "
            "repetitions before drawing conclusions.")
    missing_pins = [name for name, value in (
        ("dataset_hash", pinned_dataset),
        ("rules_hash", pinned_rules),
        ("infrastructure_id", pinned_infrastructure),
        ("telemetry_ids", pinned_telemetry)) if value is None]
    if missing_pins:
        warnings.append(
            "Fairness identifiers not pinned yet: "
            + ", ".join(missing_pins)
            + ". Pin them before trials run so sameness can be "
              "checked, not assumed.")
    if len(counterbalance["assignments"]) == 1:
        warnings.append(
            "Only one analyst is planned, so analyst order cannot "
            "be counterbalanced across analysts; treat order "
            "effects as a limitation.")

    trials: list[dict] = []
    for assignment in counterbalance["assignments"]:
        analyst_id = assignment["analyst_id"]
        order = order_by_analyst[analyst_id]
        position = 0
        for scenario_id in scenario_ids:
            for repetition in range(1, repetitions + 1):
                for order_position, configuration_id in enumerate(
                        order, start=1):
                    position += 1
                    trial = {
                        "trial_id": (
                            f"{scenario_id}-r{repetition}-"
                            f"{analyst_id}-{configuration_id}"),
                        "pair_id": (
                            f"{scenario_id}-r{repetition}-{analyst_id}"),
                        "scenario_id": scenario_id,
                        "repetition": repetition,
                        "analyst_id": analyst_id,
                        "configuration_id": configuration_id,
                        "order_position": order_position,
                        "analyst_sequence_position": position,
                        "status": "planned",
                        "dataset_hash": pinned_dataset,
                        "rules_hash": pinned_rules,
                        "infrastructure_id": pinned_infrastructure,
                        "telemetry_ids": pinned_telemetry,
                    }
                    if kind is not None:
                        trial["data_kind"] = kind
                    trials.append(trial)

    return {
        "label": "Repeated trials plan (plan only, no results)",
        "status": "planned",
        "seed": seed,
        "data_kind": kind,
        "configurations": [left, right],
        "configuration_definitions": {
            configuration_id: get_configuration(configuration_id)
            for configuration_id in (left, right)
        },
        "scenarios": scenario_ids,
        "repetitions": repetitions,
        "analysts": [a["analyst_id"]
                     for a in counterbalance["assignments"]],
        "counterbalance": counterbalance,
        "controlled_variables": controlled,
        "fairness_identifiers": {
            "dataset_hash": pinned_dataset,
            "rules_hash": pinned_rules,
            "infrastructure_id": pinned_infrastructure,
            "telemetry_ids": pinned_telemetry,
            "missing": missing_pins,
            "all_pinned": not missing_pins,
        },
        "trials": trials,
        "trial_count": len(trials),
        "pair_count": len(trials) // 2,
        "warnings": warnings,
        "note": (
            "Every analyst runs every scenario under both "
            "configurations, repeated as planned, in "
            "counterbalanced order. This is a plan: it records no "
            "results and predicts none. Run the trials, then use "
            "check_fairness and flag_deviations on the recorded "
            "trial records before comparing outcomes."),
    }
