"""Invalid explicit policies must fail before an nft transaction is rendered."""
import copy
import unittest
import host_lock


def policy():
    return dict(proxy_ips=['198.18.0.9'], proxy_port=18443, docker_mode='explicit',
                protected_bridges=[dict(interface='br-ai-proxy', subnet='172.29.201.0/24',
                                        gateway='172.29.201.1', host_tcp_ports=[10809],
                                        host_udp_ports=[10808])],
                native_bridge_patterns=['docker0', 'br-*'], dns_ips=['198.18.0.53'])


class Validation(unittest.TestCase):
    def test_retired_protected_bridges_keep_explicit_http_guard(self):
        config = dict(policy(), protected_bridges=[], socks_address=None,
                      proxy_network=None, docker_http_ingress=dict(
                          interface='br-docker-proxy', subnet='192.168.224.0/28',
                          address='192.168.224.1', port=10809))
        for protected_only in (False, True):
            rules = host_lock.render(config, protected_only=protected_only)
            self.assertNotIn('br-ai-proxy', rules)
            self.assertIn('tcp dport 10809 iifname != "br-docker-proxy" drop', rules)
            self.assertIn('tcp dport 10809 ip saddr != 192.168.224.0/28 drop', rules)
        with self.assertRaises(ValueError):
            host_lock.render({**config, 'proxy_network': {'name': 'egress-gateway'}})

    def test_docker_http_ingress_checks_interface_and_source(self):
        ingress = dict(interface='br-docker-proxy', subnet='192.168.224.0/28',
                       address='192.168.224.1', port=10809)
        text = host_lock.render({**policy(), 'docker_http_ingress': ingress})
        self.assertIn('ip daddr 192.168.224.1 tcp dport 10809 iifname != "br-docker-proxy" drop', text)
        self.assertIn('ip daddr 192.168.224.1 tcp dport 10809 ip saddr != 192.168.224.0/28 drop', text)
        for bad in (dict(interface='br-*'), dict(address='193.168.224.1'),
                    dict(address='192.168.224.0'), dict(port=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                host_lock.render({**policy(), 'docker_http_ingress': {**ingress, **bad}})

    def test_protected_only_rejects_legacy_configuration(self):
        with self.assertRaises(ValueError):
            host_lock.render(dict(proxy_ips=['198.18.0.9'], proxy_port=18443),
                             protected_only=True)

    def test_explicit_policy_rejects_ambiguous_or_unsafe_classifications(self):
        cases = [dict(native_bridge_patterns=['*']), dict(native_bridge_patterns=['eth0']),
                 dict(docker_mode='explict'), dict(protected_bridges=[])]
        for field, value in [('interface', 'br-*'), ('subnet', '0.0.0.0/0'),
                             ('gateway', '172.29.202.1'), ('host_tcp_ports', [True]),
                             ('host_udp_ports', [0])]:
            c = policy()
            c['protected_bridges'][0][field] = value
            cases.append(c)
        c = policy()
        c['protected_bridges'].append(copy.deepcopy(c['protected_bridges'][0]))
        cases.append(c)
        for update in cases:
            c = policy()
            c.update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                host_lock.render(c)


if __name__ == '__main__':
    unittest.main()
