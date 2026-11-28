"""Check names before opening any candidate public file."""
from pathlib import Path
import ast
import ipaddress
from collections import Counter
import json
import os
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "docs/public-files.txt"
# Patterns also scan the test itself. Escape literals to keep it in the public inventory.
PRIVATE_MARKERS = re.compile(r"(?:owner[-_])?(?:atl[a]s[-_][\w.:-]*|ai[-_]egress[\w.:-]*)", re.I)

# Spell the seven wire identifiers independently of the candidate under examination.
WORDS = dict(T="at" + "las_transparent", D="at" + "las_unified_dns",
             L="ai" + "_egress_lock", O="owner_ai" + "_egress_lock",
             V="ai" + "-egress-lock:v1", S="ai" + "-egress-lock.service",
             M="ai" + "-egress-manager.service")
LINUX = "platforms/linux/"
GUARD = LINUX + "guard/"

# Each template is a single reviewed use. The scanner checks the enclosing function,
# relative line, exact surrounding expression and individual marker spans.
SITES = {}


def sites(path, scope, entries):
    for line, template in entries.items():
        SITES[path, scope, line] = template


sites("core/observe/events.py", "counters", {2: """for table in (TABLE, '$L', 'shared_gateway_guard'):"""})
sites("core/observe/test_events.py", "test_drop_retains_original_and_rewritten_target_without_payload", {
    3: """self.assertIsNone(p.feed('trace id ab12 inet $L postrouting packet: oif "eth0" ip saddr 10.1.2.3 ip daddr 11.1.2.3 ip protocol tcp tcp sport 43123 tcp dport 12345'))""",
    4: """row = p.feed('trace id ab12 inet $L postrouting rule counter name denied_host drop (verdict drop)')"""})
sites(LINUX + "controller.py", "", {11: """NFT='/usr/sbin/nft'; IP='/usr/sbin/ip'; TABLE='$T'; RT='10601'; PRIORITY='10601'"""})
sites(LINUX + "render_nft.py", "render", {42: """return f'''table ip $D {{"""})
sites(GUARD + "host_lock.py", "", {12: """TABLE = '$L'""", 13: """MARKER = '$O'"""})
sites(GUARD + "host_lock.py", "render", {107: 'comment "$V"'})
sites(GUARD + "manager.py", "host_lock_ready", {
    2: """rows = json.loads(self.command(["/usr/sbin/nft", "-j", "list", "table", "inet", "$L"]))["nftables"]""",
    3: """table = any(row.get("table", {}).get("name") == "$L" and""",
    5: """row["table"].get("comment") in (None, "$V") for row in rows)""",
    6: """marker = any(row.get("chain", {}).get("name") == "$O" and""",
    7: """row["chain"].get("table") == "$L" and""",
    10: """row.get("chain", {}).get("table") == "$L" and"""})
RECOVERY = GUARD + "recovery.py"
sites(RECOVERY, "", {23: """UNITS = ('$M', 'transparent-proxy.service',""",
                     24: """'transparent-proxy-xray.service', '$S')"""})
sites(RECOVERY, "host_lock_actions", {
    4: """if (len(tables) != 1 or tables[0].get('family') != 'inet' or tables[0].get('name') != '$L' or""",
    5: """tables[0].get('comment') not in (None, '$V') or len(markers) != 1 or""",
    6: """any(markers[0].get(k) != v for k, v in {'family': 'inet', 'table': '$L', 'name': '$O'}.items())):""",
    8: """return [['nft', 'delete', 'table', 'inet', '$L']]"""})
sites(RECOVERY, "plan", {8: """preserve=(['$S (protected-network only)'] if preserve_protected_lock else []) + (['transparent-proxy-xray.service'] if preserve_backend else []) + ['xray-client.service', 'docker.service', 'local workstation services and data', 'foreign tables/routes/rules'],"""})
sites(RECOVERY, "__init__", {6: """and not (preserve_protected_lock and u == '$S'))"""})
sites(RECOVERY, "preflight_legacy", {1: """capture = self.nft_table(None, 'ip', '$T')""",
                                     10: """if capture: owned_table(capture, 'ip', '$T', token)"""})
sites(RECOVERY, "stop_units", {2: """host_lock_actions(self.nft_table(None, 'inet', '$L'))"""})
sites(RECOVERY, "cleanup", {33: """if self.nft_table(None, 'ip', '$T') or any(self.policy(None, 10601, 10601)):""",
                           41: """table = self.nft_table(None, 'inet', '$L')""",
                           49: """if self.nft_table(None, 'inet', '$L'): raise RecoveryError('host-cleanup-incomplete')"""})
sites(GUARD + "test_manager.py", "test_host_lock_requires_owned_table_and_marker_chain", {
    2: """good = {"nftables": [{"table": {"family": "inet", "name": "$L", "comment": "$V"}},""",
    3: """{"chain": {"family": "inet", "table": "$L", "name": "$O"}},""",
    4: """{"chain": {"family": "inet", "table": "$L", "name": "output", "hook": "output", "type": "filter"}},""",
    5: """{"chain": {"family": "inet", "table": "$L", "name": "forward", "hook": "forward", "type": "filter"}},""",
    6: """{"chain": {"family": "inet", "table": "$L", "name": "postrouting", "hook": "postrouting", "type": "filter"}}]}"""})
PROTECTED = GUARD + "test_protected_recovery.py"
sites(PROTECTED, "test_protected_off_cleans_capture_but_retains_host_boundary", {
    3: """task.units=tuple(u for u in task.units if u not in ('transparent-proxy-xray.service','$S'))""",
    9: """self.assertFalse(any('$L' in a for _,a in task.mutations))"""})
sites(PROTECTED, "test_missing_or_foreign_retained_boundary_fails", {
    1: """for value in (None,[{'table':{'family':'inet','name':'$L','comment':'foreign'}}]):"""})
sites(PROTECTED, "test_masked_manager_proves_inactive_before_cleanup", {8: """task.units=('$M',)"""})
FIXTURE = GUARD + "test_recovery.py"
sites(FIXTURE, "__init__", {
    13: """self.host_capture = table('ip', '$T', token)""",
    14: """self.host_lock = [{'table': {'family': 'inet', 'name': '$L', 'comment': '$V'}},""",
    15: """{'chain': {'family': 'inet', 'table': '$L', 'name': '$O'}}]"""})
sites(FIXTURE, "command", {
    13: """rows = self.host_capture if argv[-1] == '$T' else self.host_lock""",
    25: """if argv != ['nft', 'delete', 'table', 'inet', '$L']: raise AssertionError(argv)"""})
sites(FIXTURE, "test_host_capture_refusal_still_removes_exact_owned_host_lock", {
    7: """self.assertIn((None, ['nft', 'delete', 'table', 'inet', '$L']), task.mutations)"""})
sites(FIXTURE, "verify", {16: """task.verify_stopped(('$M',))"""})
sites(FIXTURE, "test_host_lock_requires_exact_scoped_marker", {
    1: """data = [{'table': {'family': 'inet', 'name': '$L', 'comment': '$V'}},""",
    2: """{'chain': {'family': 'inet', 'table': '$L', 'name': '$O'}}]""",
    3: """self.assertEqual(r.host_lock_actions(data), [['nft', 'delete', 'table', 'inet', '$L']])"""})
sites(FIXTURE, "test_legacy_preflight_requires_boot_namespace_derived_token", {2: """owned = table('ip', '$T', TOKEN)"""})
sites(FIXTURE, "test_missing_nft_table_requires_positive_absence_evidence", {
    3: """with self.assertRaises(r.RecoveryError): task.nft_table(None, 'inet', '$L')""",
    5: """self.assertIsNone(task.nft_table(None, 'inet', '$L'))"""})

MIGRATION_ROLES = {
    (LINUX+"controller.py", "T"): "Legacy host capture table associated with the boot, namespace and owner token.",
    (LINUX+"render_nft.py", "D"): "Exact legacy unified DNS table name emitted by the v1 renderer.",
    (GUARD+"host_lock.py", "L"): "Table targeted by the host firewall renderer and ownership check.",
    (GUARD+"host_lock.py", "O"): "Ownership chain used to distinguish the host lock from a foreign table.",
    (GUARD+"host_lock.py", "V"): "Versioned table comment emitted alongside the marker chain.",
    (GUARD+"manager.py", "L"): "Host table inspected before admitting namespace workers.",
    (GUARD+"manager.py", "O"): "Chain required by the manager's ownership check.",
    (GUARD+"manager.py", "V"): "Recognized ownership comment when the nft inventory includes comments.",
    (RECOVERY, "T"): "Legacy capture preflight and post-cleanup verification target.",
    (RECOVERY, "L"): "Exact firewall table checked before retaining or removing the host lock.",
    (RECOVERY, "O"): "Chain marker verified before removing a host lock.",
    (RECOVERY, "V"): "Comment validated together with chain, table name and family.",
    (RECOVERY, "M"): "Legacy namespace manager stop barrier before cleanup.",
    (RECOVERY, "S"): "Legacy firewall unit handled according to protected-lock preservation mode.",
    ("core/observe/events.py", "L"): "Observer reads named counters for this existing table.",
    ("core/observe/test_events.py", "L"): "Synthetic observer fixture attributes a trace event to the legacy firewall.",
    (GUARD+"test_manager.py", "L"): "Synthetic table inventory for worker admission.",
    (GUARD+"test_manager.py", "O"): "Synthetic owner-chain identity used in admission tests.",
    (GUARD+"test_manager.py", "V"): "Synthetic table identity comment for admission tests.",
    (FIXTURE, "T"): "Synthetic owner validation for legacy capture cleanup.",
    (FIXTURE, "L"): "Synthetic inventory for exact host cleanup.",
    (FIXTURE, "O"): "Synthetic marker for accepted and rejected ownership scenarios.",
    (FIXTURE, "V"): "Synthetic ownership comment for exact-table checks.",
    (FIXTURE, "M"): "Synthetic manager stop barrier in teardown tests.",
    (PROTECTED, "L"): "Synthetic firewall in protected recovery scenarios.",
    (PROTECTED, "S"): "Synthetic unit retained in protected mode.",
    (PROTECTED, "M"): "Synthetic unit used to exercise the manager stop barrier.",
}
DOC_ROWS = {f"| `{path}` | `{WORDS[key]}` | {role} |" for (path, key), role in MIGRATION_ROLES.items()}


def marker_errors(name, source):
    entries = {key: value for key, value in SITES.items() if key[0] == name}
    scopes = []
    if entries:
        scopes = [node for node in ast.walk(ast.parse(source))
                  if isinstance(node, (ast.ClassDef, ast.FunctionDef))]
    errors = []
    used = Counter()
    for lineno, line in enumerate(source.splitlines(), 1):
        line = line.strip()
        hits = [m.group() for m in PRIVATE_MARKERS.finditer(line)]
        if not hits:
            continue
        if name == "docs/migration.md" and line in DOC_ROWS:
            used[line] += 1
            continue
        scope = max((n for n in scopes if n.lineno <= lineno <= n.end_lineno),
                    key=lambda n: n.lineno, default=None)
        key = (name, scope.name if scope else "", lineno - scope.lineno if scope else lineno)
        template = entries.get(key, "")
        tokens = [WORDS[tag] for tag in re.findall(r"\$([A-Z])", template)]
        expected = re.sub(r"\$([A-Z])", lambda m: WORDS[m[1]], template)
        if line != expected or hits != tokens:
            errors.append(lineno)
        used[key] += 1
    required = DOC_ROWS if name == "docs/migration.md" else entries
    if any(used[entry] != 1 for entry in required):
        errors.append("missing or duplicate reviewed use")
    return errors



IPV4_LITERAL = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
ALLOWED_IPV4_NETWORKS = tuple(map(ipaddress.IPv4Network, (
    "100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15",
)))
PUBLIC_IPV4_ALLOWLIST = frozenset({
    # DNS examples and individually reviewed public addresses used in fixtures.
    "1.1.1.1", "1.1.1.2", "1.1.1.3", "8.8.8.0", "8.8.8.1", "8.8.8.8", "9.9.9.9",
    "88.1.2.3", "193.168.224.1", "223.5.5.5",
    # Specific routing and traffic-classification examples.
    "11.0.0.0", "11.0.0.1", "11.0.0.2", "11.1.1.1", "11.1.2.3", "11.123.45.67",
    "30.0.0.0", "30.0.0.2", "30.1.1.1", "33.0.0.0", "33.0.0.2", "33.1.1.1",
})


def public_ipv4_errors(source):
    errors = []
    for lineno, line in enumerate(source.splitlines(), 1):
        for literal in IPV4_LITERAL.findall(line):
            try:
                address = ipaddress.IPv4Address(literal)
            except ipaddress.AddressValueError:
                continue
            if (literal in PUBLIC_IPV4_ALLOWLIST or address.is_private or address.is_loopback
                    or address.is_link_local or address.is_multicast or address.is_unspecified
                    or address.is_reserved or any(address in net for net in ALLOWED_IPV4_NETWORKS)):
                continue
            errors.append(lineno)
            break
    return errors


def checked_names(names):
    private = {"client.json", "device.json", "golden.live.json", "PLAN.internal.md"}
    for name in names:
        path = Path(name)
        if (path.is_absolute() or path.as_posix() != name or ".." in path.parts or
                path.name in private or (ROOT / path).resolve() != ROOT / path):
            raise ValueError("Unsafe public inventory path")
    return names


class PublicTree(unittest.TestCase):
    def test_reviewed_public_files_only(self):
        approved = INVENTORY.read_text().splitlines()
        self.assertEqual(approved, sorted(set(approved)))
        raw = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT)
        names = {os.fsdecode(name) for name in raw.split(b"\0") if name}
        self.assertEqual(names, set(approved), "Public file inventory requires review")

        for name in checked_names(approved):
            path = ROOT / name
            with self.subTest(path=name):
                self.assertFalse(path.is_symlink())
                self.assertTrue(path.is_file())
                self.assertNotIn(path.name, {"client.json", "device.json", "golden.live.json", "PLAN.internal.md"})
                source = path.read_text(encoding="utf-8")
                self.assertEqual(marker_errors(name, source), [], "Review identifier usage")
                self.assertEqual(public_ipv4_errors(source), [], "Unapproved public IPv4 address")
                self.assertFalse(re.search(r"/(?:Users|home)/[a-zA-Z0-9_-]+/", source),
                                 "Review user-specific paths")
                for term in os.environ.get("TPROXY_REVIEW_FORBIDDEN", "").splitlines():
                    if term and term.casefold() in source.casefold():
                        self.fail("Deployment-specific text")

    def test_public_examples_have_the_documented_roles(self):
        for role in ("minimal", "host-dns", "gateway"):
            device = json.loads((ROOT / f"examples/device.v2.{role}.json").read_text())
            self.assertEqual(device["schema_version"], 2)
            self.assertEqual(device["backend"], "direct")
            self.assertNotIn("source_config", device)
        policy = json.loads((ROOT / "policies/policy.example.json").read_text())
        self.assertEqual(policy["routing"]["rules"], [])

    def test_marker_families_and_private_address_policy(self):
        for word in ["at"+"las_any", "AT"+"LAS-table", "ai"+"-egress", "AI"+"_EGRESS",
                     "ai"+"-egress-guard", "ai"+"_egress_manager", "owner_ai"+"-egress-new",
                     WORDS["O"]+"_extra", WORDS["S"]+".disabled"]:
            with self.subTest(word=word):
                self.assertTrue(marker_errors("foreign.md", word))
        self.assertEqual(marker_errors("network.md", "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"), [])
        self.assertEqual(public_ipv4_errors("ok\n" + "142.250." + "1.2"), [2])
        self.assertEqual(public_ipv4_errors("10.23.0.53 203.0.113.7"), [])

    def test_site_context_rejects_reuse_repetition_and_swapped_markers(self):
        name = GUARD + "host_lock.py"
        original = (ROOT / checked_names([name])[0]).read_text()
        self.assertEqual(marker_errors(name, original), [])
        assignment = "TABLE = " + repr(WORDS["L"])
        for value in [original + "\n" + assignment, original.replace(assignment, assignment+"; "+assignment),
                      original.replace(assignment, "TABLE = "+repr(WORDS["O"])),
                      original.replace(assignment, "TABLE = "+repr(WORDS["L"]+"_test")),
                      original.replace(assignment, "TABLE = "+repr(WORDS["V"])),
                      original.replace(assignment, "OTHER = "+repr(WORDS["L"]))]:
            self.assertTrue(marker_errors(name, value))

    def test_migration_rejects_relabelled_and_repeated_rows(self):
        name = "docs/migration.md"
        source = (ROOT / checked_names([name])[0]).read_text()
        self.assertEqual(marker_errors(name, source), [])
        row = next(iter(sorted(DOC_ROWS)))
        self.assertTrue(marker_errors(name, source + "\n" + row))
        self.assertTrue(marker_errors(name, source.replace(row, row.replace(" | ", " | Mirror ", 1))))

    def test_migration_documents_each_reviewed_file_and_identifier(self):
        documented = {(name, tag) for (name, scope, line), template in SITES.items()
                      for tag in re.findall(r"\$([A-Z])", template)}
        self.assertEqual(set(MIGRATION_ROLES), documented)
