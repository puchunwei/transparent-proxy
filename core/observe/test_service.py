import json
import unittest
from unittest.mock import Mock

from core.config import minimal_device, validate_v2
from core.observe import service
from core.worker import System


class ObservationService(unittest.TestCase):
    def test_logging_is_explicit_and_starts_in_trial_and_boot(self):
        for enabled in (None, False, True):
            raw = minimal_device()
            if enabled is not None:
                raw["logging"] = {"enabled": enabled}
            runtime = Mock(device=validate_v2(raw))
            System(runtime).start()
            starts = [call.args[-1] for call in runtime.cmd.call_args_list]
            self.assertEqual("tproxy-logs.service" in starts, enabled is True)
        for bad in ("true", 1, None):
            with self.assertRaises(ValueError):
                validate_v2(dict(minimal_device(), logging={"enabled": bad}))

    def test_heartbeats_are_from_the_active_worker_in_this_run(self):
        value = dict(timestamp=101, active=True, namespace="ns1", scope="host", sampled=True)
        self.assertTrue(service.current_host(value, "ns1", 100, 102))
        for bad in (dict(scope="proxy"), dict(namespace="ns2"), dict(active=False), dict(sampled=False),
                    dict(timestamp=99), dict(timestamp=104), dict(timestamp=float("nan"))):
            self.assertFalse(service.current_host(dict(value, **bad), "ns1", 100, 102))
        self.assertFalse(service.current_host(value, "ns1", 100, 192))

    def test_journal_records_are_bounded_and_only_store_core_error_categories(self):
        output = Mock()
        row = {"_SYSTEMD_UNIT": "tproxy-core.service", "MESSAGE": "failed to dial CONFIDENTIAL"}
        lines = [b"bad json", b"{" + b"z" * 85000,
                 json.dumps(dict(row, _SYSTEMD_UNIT="other.service")).encode(), json.dumps(row).encode()]
        reader = service.JournalRecords(output)
        data = b"\n".join(lines) + b"\n"
        for start in range(0, len(data), 131):
            reader.feed(data[start:start+131])
        output.append.assert_called_once()
        event = output.append.call_args.args[0]
        self.assertEqual(event["unit"], "tproxy-core.service")
        self.assertEqual(event["kind"], "proxy_error")
        self.assertNotIn("CONFIDENTIAL", repr(event))
