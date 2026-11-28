"""Golden-render parity gate.

Purpose: prove that a refactor did not change what the engine emits.
The check is data-driven and keeps private material outside the repository:
it reads a device config and a golden hash file from the environment and
never prints or stores rendered content.

    TPROXY_PARITY_DEVICE=/path/to/device.json
    TPROXY_PARITY_GOLDEN=/path/to/golden.json
    TPROXY_TEST_ARTIFACTS=/path/on/data/disk

When the variables are absent the tests skip, so the default suite stays
runnable on any machine without access to a live device.
"""
import hashlib
import json
import os
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOST = ROOT / 'platforms' / 'linux'
if str(HOST) not in sys.path:
    sys.path.insert(0, str(HOST))

import controller  # noqa: E402
import render_nft  # noqa: E402


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class RenderParity(unittest.TestCase):
    def setUp(self):
        device = os.environ.get('TPROXY_PARITY_DEVICE')
        golden = os.environ.get('TPROXY_PARITY_GOLDEN')
        if not device or not golden:
            self.skipTest('parity gate not configured')
        self.device_path = pathlib.Path(device)
        self.golden_path = pathlib.Path(golden)
        self.device = json.loads(self.device_path.read_text())
        self.golden = json.loads(self.golden_path.read_text())
        source = os.environ.get('TPROXY_PARITY_SOURCE') or self.device['source_config']
        self.source_path = pathlib.Path(source)
        self.source = json.loads(self.source_path.read_text())

    def test_runtime_unchanged(self):
        rendered = canonical(controller.render_config(self.source, self.device))
        self.assertEqual(digest(rendered), self.golden['runtime_sha256'])

    def test_nft_unchanged(self):
        self.assertEqual(digest(render_nft.render(self.device)), self.golden['nft_sha256'])

    def test_source_not_modified(self):
        self.assertEqual(
            hashlib.sha256(self.source_path.read_bytes()).hexdigest(),
            self.golden['source_sha256'],
        )

    def test_structure_unchanged(self):
        config = controller.render_config(self.source, self.device)
        self.assertEqual(
            [item.get('tag') for item in config.get('outbounds', [])],
            self.golden['outbound_tags'],
        )
        self.assertEqual(
            len(config.get('routing', {}).get('rules', [])),
            self.golden['routing_rules'],
        )
        self.assertEqual(
            [[item.get('tag'), item.get('port')] for item in config.get('inbounds', [])],
            self.golden['inbounds'],
        )
        self.assertEqual(
            len(config.get('dns', {}).get('servers', [])),
            self.golden['dns_servers'],
        )


if __name__ == '__main__':
    unittest.main()
