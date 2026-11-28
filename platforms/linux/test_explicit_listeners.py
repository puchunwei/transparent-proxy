"""Single-core explicit listener safety using synthetic source configuration."""
import copy
import unittest
import controller


class ExplicitListenerTests(unittest.TestCase):
    def settings(self):
        return {'preserve_source_inbounds': True, 'explicit_proxy_listeners': [
            {'address': '172.16.234.1', 'http_port': 10809, 'socks_port': 10808}]}

    def source(self):
        return {'inbounds': [{'tag': 'original-http', 'listen': '127.0.0.1',
            'port': 10809, 'protocol': 'http', 'settings': {'accounts': [
                {'user': 'synthetic', 'pass': 'synthetic'}]}}]}

    def test_adds_http_and_udp_socks_without_source_credentials_or_sniffing(self):
        source = self.source(); settings = self.settings()
        before = copy.deepcopy((source, settings))
        result = controller.render_inbounds(source, settings)
        self.assertEqual(result[1], source['inbounds'][0])
        self.assertEqual(result[2:], [
            {'tag': 'docker-explicit-http-172.16.234.1-10809', 'listen': '172.16.234.1',
             'port': 10809, 'protocol': 'http', 'settings': {}},
            {'tag': 'docker-explicit-socks-172.16.234.1-10808', 'listen': '172.16.234.1',
             'port': 10808, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True, 'ip': '172.16.234.1'}}])
        self.assertEqual((source, settings), before)
        result[1]['settings']['accounts'][0]['pass'] = 'changed'
        self.assertEqual(source, before[0])

    def test_absent_setting_keeps_legacy_rendering(self):
        self.assertEqual(len(controller.render_inbounds(self.source(), {})), 1)
        settings = self.settings(); settings.pop('explicit_proxy_listeners')
        self.assertEqual(len(controller.render_inbounds(self.source(), settings)), 2)

    def test_rejects_public_wildcard_nonunicast_and_malformed_listener_values(self):
        bad = [None, {}, '172.16.234.1', [None], [{}]]
        row = self.settings()['explicit_proxy_listeners'][0]
        bad += [[{**row, 'address': value}] for value in [
            '0.0.0.0', '8.8.8.8', '127.0.0.1', '224.0.0.1', '240.0.0.1',
            '::1', 'localhost', 2886797825, True, '172.16.234.1/24']]
        bad += [[{**row, key: value}] for key in ['http_port', 'socks_port']
                for value in [True, '10809', None, 0, 65536]]
        bad += [[{**row, 'tag': 'injected'}]]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                controller.render_inbounds(self.source(), {'explicit_proxy_listeners': value})

    def test_rejects_duplicate_endpoint_and_generated_tag_collision(self):
        row = self.settings()['explicit_proxy_listeners'][0]
        for rows in [[row, row], [{**row, 'socks_port': 10809}]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                controller.render_inbounds(self.source(), {'explicit_proxy_listeners': rows})
        for change in [{'listen': '172.16.234.1'}, {'tag': 'docker-explicit-http-172.16.234.1-10809'}]:
            source = self.source(); source['inbounds'][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                controller.render_inbounds(source, self.settings())

    def test_multiple_private_addresses_and_port_boundaries_are_supported(self):
        settings = self.settings()
        settings['explicit_proxy_listeners'] += [{'address': '10.5.0.1', 'http_port': 1, 'socks_port': 65535}]
        result = controller.render_inbounds(self.source(), settings)
        self.assertEqual([(r['listen'], r['port']) for r in result[2:]], [
            ('172.16.234.1', 10809), ('172.16.234.1', 10808), ('10.5.0.1', 1), ('10.5.0.1', 65535)])


if __name__ == '__main__': unittest.main()
