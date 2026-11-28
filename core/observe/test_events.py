import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch


class EventsTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).with_name('events.py')
        self.assertTrue(path.exists(), 'metadata observer is not implemented')
        spec = importlib.util.spec_from_file_location('events', path)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    def test_drop_retains_original_and_rewritten_target_without_payload(self):
        p = self.m.TraceParser('host')
        self.assertIsNone(p.feed('trace id ab12 inet egress_event_observer output packet: oif "eth0" ip saddr 10.1.2.3 ip daddr 100.64.75.85 ip protocol tcp tcp sport 43123 tcp dport 22 @th,64,96 0x736563726574'))
        self.assertIsNone(p.feed('trace id ab12 inet ai_egress_lock postrouting packet: oif "eth0" ip saddr 10.1.2.3 ip daddr 11.1.2.3 ip protocol tcp tcp sport 43123 tcp dport 12345'))
        row = p.feed('trace id ab12 inet ai_egress_lock postrouting rule counter name denied_host drop (verdict drop)')
        self.assertEqual(row['first_observed']['destination'], '100.64.75.85')
        self.assertEqual(row['observed']['destination'], '11.1.2.3')
        self.assertEqual(row['chain'], 'postrouting')
        self.assertEqual(row['verdict'], 'drop')
        self.assertNotIn('736563726574', json.dumps(row))
        self.assertNotIn('raw', row)

    def test_accept_does_not_mean_block_and_policy_drop_is_recorded(self):
        p = self.m.TraceParser('gateway')
        packet = 'trace id ef01 inet x output packet: ip saddr 127.0.0.1 ip daddr 127.0.0.2 ip protocol udp udp sport 3 udp dport 4'
        p.feed(packet)
        self.assertIsNone(p.feed('trace id ef01 inet x output policy accept'))
        self.assertEqual(p.feed('trace id ef01 inet x forward policy drop')['verdict'], 'drop')
        self.assertIsNone(p.feed('unrelated arbitrary text'))

    def test_ipv6_and_missing_packet_are_honest(self):
        p = self.m.TraceParser('gateway')
        p.feed('trace id ef01 inet x output packet: ip6 saddr ::1 ip6 daddr 2001:db8::1 ip6 nexthdr tcp tcp sport 3 tcp dport 443')
        row = p.feed('trace id ef01 inet x output rule drop (verdict drop)')
        self.assertEqual(row['first_observed']['destination'], '2001:db8::1')
        row = p.feed('trace id dead inet x output rule drop (verdict drop)')
        self.assertIsNone(row['first_observed'])

    def test_store_bounded_private_and_report_excludes_probe_noise(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self.m.Store(Path(directory), 'host', max_bytes=3000, file_bytes=600)
            for i in range(30):
                store.append({'kind': 'blocked', 'scope': 'host', 'verdict': 'drop', 'table': 'test', 'chain': 'output', 'original': {'destination': '203.0.113.1', 'destination_port': 443, 'protocol': 'tcp'}, 'diagnostic': i % 2 == 0})
            files = list(Path(directory).glob('host-*.jsonl'))
            self.assertLessEqual(sum(p.stat().st_size for p in files), 3000)
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in files))
            result = self.m.report(Path(directory), hours=24)
            self.assertGreater(result['blocked_samples'], 0)
            self.assertGreater(result['diagnostic_samples_excluded'], 0)
            self.assertTrue(result['sampled'])

    def test_proxy_failures_are_distinct_and_never_store_message_or_credentials(self):
        row = self.m.proxy_failure({'MESSAGE': '[Warning] proxy: failed to dial tcp:example.org:443 token=SECRET https://u:p@example.org/?token=SECRET'})
        self.assertEqual(row['kind'], 'proxy_error')
        self.assertNotIn('SECRET', json.dumps(row))
        self.assertIsNone(self.m.proxy_failure({'MESSAGE': 'domain foo.example will use the first DNS'}))

    def test_retention_uses_creation_not_recently_refreshed_mtime(self):
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory)/f'host-{int((time.time()-15*86400)*1e9):020d}.jsonl'
            old.write_text(json.dumps({'timestamp': time.time(), 'kind': 'counters'})+'\n')
            self.m.Store(Path(directory), 'host')
            self.assertFalse(old.exists())

    def test_recent_is_global_timestamp_order_across_scopes(self):
        with tempfile.TemporaryDirectory() as directory:
            row = {'kind': 'blocked', 'scope': 'host', 'table': 'x', 'chain': 'out', 'verdict': 'drop'}
            now = time.time()
            (Path(directory)/'host-test.jsonl').write_text(''.join(json.dumps(dict(row,timestamp=now-100-i))+'\n' for i in range(110)))
            (Path(directory)/'gateway-test.jsonl').write_text(json.dumps(dict(row,scope='gateway',timestamp=now))+'\n')
            recent = self.m.report(Path(directory))['recent']
            self.assertEqual(len(recent), 100)
            self.assertEqual(recent[0]['scope'], 'gateway')

    def test_disk_full_does_not_prevent_observer_removal_and_lock_close(self):
        store = Mock()
        store.append.side_effect = OSError('disk full')
        store.status.side_effect = OSError('disk full')
        with patch.object(self.m, 'owned', return_value=True), patch.object(self.m, 'counters', return_value={}), \
             patch.object(self.m, 'command') as command, patch.object(self.m.os, 'close') as close:
            with self.assertRaises(OSError): self.m.cleanup(store, 'host', 'net:[1]', True, 42)
            command.assert_called_once_with(['nft', 'delete', 'table', 'inet', self.m.TABLE])
            close.assert_called_once_with(42)


if __name__ == '__main__':
    unittest.main()
