"""The security study's scoring rule (security/campaign.py), on synthetic alerts."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from web_testing_agent.security.campaign import (
    APPS_FILE,
    check_explorer_signed_in,
    run_abandoning_after,
    score,
    site_root,
)

VULNS = [
    {"id": "R", "title": "reflected", "cwe": [79], "paths": ["/search.php"], "param": "q",
     "detectable": True},
    {"id": "S", "title": "stored", "cwe": [89], "paths": ["/register.php", "/similar.php"],
     "detectable": True},
    {"id": "L", "title": "logic", "cwe": [840], "paths": ["/cart.php"], "detectable": False},
]


def alert(cwe, url, param="", confidence="Medium", risk="High"):
    return {"cweid": str(cwe), "url": url, "param": param, "confidence": confidence,
            "risk": risk, "pluginId": "1", "alert": "x", "method": "GET"}


def test_an_alert_counts_only_with_its_cwe_path_and_documented_parameter():
    result = score([alert(79, "http://wp/search.php?q=1", "q"),
                    alert(79, "http://wp/search.php?x=1", "x")], VULNS)
    assert result["by_vulnerability"]["R"]["found"]
    assert len(result["by_vulnerability"]["R"]["alerts"]) == 1
    # the same class on another parameter of the same page is left for triage
    assert [a["param"] for a in result["unmatched_in_documented_classes"]] == ["x"]


def test_a_stored_vulnerability_matches_its_source_or_its_sink():
    assert score([alert(89, "http://wp/similar.php")], VULNS)["by_vulnerability"]["S"]["found"]
    assert score([alert(89, "http://wp/register.php")], VULNS)["by_vulnerability"]["S"]["found"]


def test_false_positive_confidence_and_other_classes_are_ignored():
    result = score([alert(79, "http://wp/search.php", "q", confidence="False Positive"),
                    alert(200, "http://wp/search.php", "q")], VULNS)
    assert result["found"] == 0
    assert result["unmatched_in_documented_classes"] == []


def test_counts_separate_detectable_from_documented():
    result = score([alert(79, "http://wp/search.php", "q")], VULNS)
    assert (result["found"], result["found_detectable"], result["detectable"],
            result["documented"]) == (1, 1, 2, 3)


def test_the_study_config_is_well_formed():
    apps = json.loads(Path(APPS_FILE).read_text(encoding="utf-8"))
    for name, app in apps.items():
        if name.startswith("_"):
            continue
        ids = [v["id"] for v in app["vulnerabilities"]]
        assert len(ids) == len(set(ids))
        for vuln in app["vulnerabilities"]:
            assert vuln["cwe"] and isinstance(vuln["detectable"], bool)
            # A documented-only vulnerability may have no page (DVNA's session secret is
            # configuration); one the scan can find needs one.
            if vuln["detectable"]:
                assert vuln["paths"] or vuln.get("path_pattern"), (name, vuln["id"])
            assert all(p.startswith("/") for p in vuln["paths"])
            if vuln.get("path_pattern"):
                re.compile(vuln["path_pattern"])


def test_detectability_of_the_new_applications_follows_the_fixed_class_table():
    # DVNA and Juice Shop (added 2026-12-16) mark a vulnerability detectable exactly when
    # one of its CWEs belongs to a row of bwapp_truth.CLASSES, written 2026-11-26.
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "bwapp_truth", Path(APPS_FILE).parents[1] / "scripts" / "security" / "bwapp_truth.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    table = {c for _, cwes, detectable in module.CLASSES if detectable for c in cwes}
    apps = json.loads(Path(APPS_FILE).read_text(encoding="utf-8"))
    for name in ("dvna", "juiceshop"):
        for vuln in apps[name]["vulnerabilities"]:
            assert vuln["detectable"] == bool(set(vuln["cwe"]) & table), (name, vuln["id"])
    assert sum(v["detectable"] for v in apps["dvna"]["vulnerabilities"]) == 7
    assert sum(v["detectable"] for v in apps["juiceshop"]["vulnerabilities"]) == 14


def test_a_path_pattern_matches_an_endpoint_with_an_id_and_strict_needs_a_parameter():
    vulns = [{"id": "T", "title": "track", "cwe": [79], "paths": [],
              "path_pattern": r"/rest/track-order/[^/]+", "detectable": True},
             {"id": "G", "title": "guestbook", "cwe": [79], "paths": ["/guestbook.php"],
              "detectable": True}]
    result = score([alert(79, "http://js:3000/rest/track-order/5267-abc"),
                    alert(79, "http://js:3000/rest/track-order"),
                    alert(79, "http://wp/guestbook.php", "comment")], vulns)
    by = result["by_vulnerability"]
    assert by["T"]["found"] and not by["T"]["found_strict"]  # the alert names no parameter
    assert by["G"]["found"] and by["G"]["found_strict"]
    assert (result["found_detectable"], result["found_detectable_strict"]) == (2, 1)
    # the bare /rest/track-order (no id) is not the documented endpoint
    assert len(result["unmatched_in_documented_classes"]) == 1


def test_the_strict_rule_reads_every_matched_alert_not_only_the_five_kept():
    vulns = [{"id": "D", "title": "dom", "cwe": [79], "paths": ["/x.php"], "detectable": True}]
    alerts = [alert(79, "http://wp/x.php") for _ in range(6)] + [alert(79, "http://wp/x.php", "p")]
    result = score(alerts, vulns)
    assert len(result["by_vulnerability"]["D"]["alerts"]) == 5
    assert result["by_vulnerability"]["D"]["found_strict"]


def test_the_random_control_shares_the_explorers_action_space():
    from web_testing_agent.hybrid.run import ARMS, HybridConfig, _settings
    from web_testing_agent.security.campaign import RANDOM_ARM

    config = HybridConfig()
    assert ARMS[RANDOM_ARM]["kind"] == "random"
    assert _settings(config, ARMS[RANDOM_ARM]) == _settings(config, ARMS["hybrid_final_v5"])
    assert _settings(config, ARMS["random_v5_ep100"]) == \
        _settings(config, ARMS["hybrid_final_v5_ep100"])


def test_the_episode_length_arms_change_only_the_episode_length():
    from web_testing_agent.hybrid.run import ARMS

    for new, base, steps in (("hybrid_final_v5_ep100", "hybrid_final_v5", 100),
                             ("hybrid_curiosity_v5_pub_ep40", "hybrid_curiosity_v5_pub", 40),
                             ("random_v5_ep100", "random_v5", 100)):
        assert {k: v for k, v in ARMS[new].items() if k != "episode_steps"} == \
            {k: v for k, v in ARMS[base].items() if k != "episode_steps"}
        assert ARMS[new]["episode_steps"] == steps


def test_juice_shop_challenges_that_share_a_flaw_are_one_entry():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "juiceshop_truth",
        Path(APPS_FILE).parents[1] / "scripts" / "security" / "juiceshop_truth.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    challenges = [{"key": k, "name": k, "category": "Injection", "description": "d"}
                  for keys, *_ in module.FLAWS.values() for k in keys]
    challenges.append({"key": "other", "name": "Other", "category": "Misc",
                       "description": "<b>x</b>"})
    vulns = module.build(challenges)
    login = next(v for v in vulns if v["id"] == "JS-SQLI-LOGIN")
    assert len(login["challenges"]) == 4 and login["param"] == "email"
    assert [v["detectable"] for v in vulns].count(True) == len(module.FLAWS)
    assert vulns[-1] == {"id": "JS-001", "title": "Other", "cwe": [0], "paths": [],
                         "detectable": False, "challenges": ["other"], "note": "Misc: x"}
    with pytest.raises(SystemExit):
        module.build(challenges[1:])  # a challenge of FLAWS missing from this version


def test_the_site_root_drops_the_start_pages_path():
    # bWAPP starts on a page; its other pages are not under it.
    assert site_root("http://bwapp/login.php") == "http://bwapp"
    assert site_root("http://wp/") == "http://wp"
    assert site_root("http://dvwa:8080/setup.php?x=1") == "http://dvwa:8080"


def test_login_macros_name_controls_the_way_the_explorers_registry_does():
    # The explorer matches a step's selector as an exact string against its registry's
    # own: [id="..."] for an element with an id, tag[name="..."] with quotes otherwise.
    # bWAPP's input[name=login] matched nothing, and every Katalyze run explored signed out.
    registry_form = re.compile(r'^(\[id="[^"]+"\]|[a-z]+\[name="[^"]+"\])$')
    apps = json.loads(Path(APPS_FILE).read_text(encoding="utf-8"))
    for name, app in apps.items():
        for step in (app.get("login") or []) if isinstance(app, dict) else []:
            if step.get("selector"):
                assert registry_form.match(step["selector"]), (name, step)
            else:
                assert step.get("id") or step.get("text"), (name, step)


class _Locator:
    def __init__(self, n):
        self.n = n

    def count(self):
        return self.n


class _Page:
    url = "http://app/portal.php"

    def __init__(self, fields):
        self.fields = fields

    def locator(self, selector):
        return _Locator(self.fields.get(selector, 0))


class _Env:
    def __init__(self, landed, fields):
        self._bootstrap_steps = 0
        self._landed = landed
        self._browser = type("B", (), {"page": _Page(fields)})()

    def reset(self):
        self._bootstrap_steps = self._landed


LOGIN = [{"type": "TYPE", "id": "login", "params": {"value": "u"}},
         {"type": "TYPE", "id": "password", "params": {"value": "p"}},
         {"type": "CLICK", "selector": 'button[name="form"]'}]


def test_the_explorers_sign_in_must_land_every_step_and_leave_the_form():
    check_explorer_signed_in(_Env(3, {}), LOGIN)
    with pytest.raises(RuntimeError, match="0/3"):
        check_explorer_signed_in(_Env(0, {'[id="login"]': 1}), LOGIN)
    with pytest.raises(RuntimeError):
        # every step matched, yet the sign-in form is still there
        check_explorer_signed_in(_Env(3, {'[id="login"]': 1}), LOGIN)


def test_a_hung_explorer_is_abandoned_and_an_error_still_raises():
    import threading

    release = threading.Event()
    assert run_abandoning_after(release.wait, 0.2) is True
    release.set()
    assert run_abandoning_after(lambda: None, 5) is False

    def fail():
        raise RuntimeError("sign-in")

    with pytest.raises(RuntimeError, match="sign-in"):
        run_abandoning_after(fail, 5)


def test_the_browsers_host_gate_aborts_requests_to_other_hosts():
    from web_testing_agent.envs.browser_session import _host_gate

    class Route:
        def __init__(self, url):
            self.request = type("R", (), {"url": url})()
            self.outcome = None

        def continue_(self):
            self.outcome = "continue"

        def abort(self, reason):
            self.outcome = reason

    gate = _host_gate({"bwapp"})
    inside, outside = Route("http://bwapp/portal.php?x=1"), Route("https://www.facebook.com/")
    gate(inside)
    gate(outside)
    assert (inside.outcome, outside.outcome) == ("continue", "blockedbyclient")
