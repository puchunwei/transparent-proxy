"""Docker bridge registry and endpoint ownership without host networking."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import bridge
import host_lock
from manager import GuardError

NETWORK={'Id':'a'*64,'Name':'synthetic','Driver':'bridge','Internal':False,'Options':{},'IPAM':{'Config':[{'Subnet':'172.29.0.0/16','Gateway':'172.29.0.1'}]}}

class BridgeTests(unittest.TestCase):
    def test_new_bridge_generates_interface_source_destination_rule(self):
        rows=bridge.registrations([NETWORK],'169.254.174.41')
        self.assertEqual(rows,[{'interface':'br-aaaaaaaaaaaa','subnet':'172.29.0.0/16','gateway':'172.29.0.1'}])
        text=host_lock.render({'proxy_ips':['198.18.0.1'],'proxy_port':443,'socks_address':'169.254.174.41','socks_port':10808,'docker_bridges':rows})
        rules=text.split('chain input')[1].split('chain output')[0]
        self.assertIn('iifname "br-aaaaaaaaaaaa" ip saddr 172.29.0.0/16 ip daddr { 169.254.174.41, 172.29.0.1 }',rules)
        self.assertTrue(rules.index('accept')<rules.index('th dport 10808 drop'))
        self.assertNotIn('172.29.0.0/16',text.split('chain forward')[1])
        self.assertNotIn('0.0.0.0',rules)

    def test_docker_allocated_gateway_may_be_absent_from_network_ipam(self):
        network={**NETWORK,'IPAM':{'Config':[{'Subnet':'172.16.252.0/24'}]}}
        rows=bridge.registrations([network],'172.16.255.254')
        self.assertEqual(rows,[{'interface':'br-aaaaaaaaaaaa','subnet':'172.16.252.0/24'}])
        text=host_lock.render({'proxy_ips':['198.18.0.1'],'proxy_port':443,
            'socks_address':'172.16.255.254','docker_bridges':rows})
        rules=text.split('chain input')[1].split('chain output')[0]
        self.assertIn('iifname "br-aaaaaaaaaaaa" ip saddr 172.16.252.0/24 ip daddr { 172.16.255.254 }',rules)
        self.assertNotIn('172.16.252.1',rules)
        self.assertIn('th dport 10808 drop',rules)

    def test_discovery_quarantines_each_bad_network_without_losing_valid_rows(self):
        good={**NETWORK,'Name':'good'}
        conflicting={**NETWORK,'Id':'b'*64,'Name':'conflict','IPAM':{'Config':[{'Subnet':'172.16.0.0/16'}]}}
        public={**NETWORK,'Id':'c'*64,'Name':'public','IPAM':{'Config':[{'Subnet':'8.8.8.0/24'}]}}
        malformed={**NETWORK,'Id':'d'*64,'Name':'malformed','IPAM':{'Config':[None]}}
        class System:
            def command(self,argv):
                return ' '.join(row['Id'] for row in (good,conflicting,public,malformed)) if 'ls' in argv else json.dumps([good,conflicting,public,malformed])
        rows=bridge.discover(System(),'172.16.255.254')
        self.assertEqual(list(rows),bridge.registrations([good],'172.16.255.254'))
        self.assertEqual(rows.rejected,{'b'*64,'conflict','c'*64,'public','d'*64,'malformed'})

    def test_internal_and_unsupported_never_registered(self):
        rows=[{**NETWORK,'Internal':True},{**NETWORK,'Driver':'macvlan'}]
        self.assertEqual(bridge.registrations(rows,'169.254.174.41'),[])

    def test_bad_interface_public_subnet_and_endpoint_collision_fail(self):
        for row in ({**NETWORK,'Options':{'com.docker.network.bridge.name':'eth0; accept'}},
                    {**NETWORK,'IPAM':{'Config':[{'Subnet':'8.8.8.0/24','Gateway':'8.8.8.1'}]}},
                    {**NETWORK,'IPAM':{'Config':[{'Subnet':'169.254.0.0/16','Gateway':'169.254.0.1'}]}}):
            with self.assertRaises(GuardError):bridge.registrations([row],'169.254.174.41')

    def test_endpoint_must_be_private_nonloopback(self):
        for value in ('0.0.0.0','127.0.0.1','8.8.8.8','::1'):
            with self.assertRaises(GuardError):bridge.endpoint(value)

    def test_existing_unowned_address_refused(self):
        with self.assertRaises(GuardError):bridge.verify_address([{'ifname':'lo','addr_info':[{'local':'169.254.174.41','prefixlen':32,'label':'lo:tproxy'}]}], '169.254.174.41',None,{'epoch':'a'})

    def test_malformed_ownership_cannot_be_overwritten_when_address_is_absent(self):
        with self.assertRaises(GuardError):bridge.validate_owner({'foreign':True})
        with self.assertRaises(GuardError):bridge.validate_owner({'address':'169.254.174.41','runtime_identity':{}})

    def test_owned_address_requires_exact_interface_prefix_label_epoch(self):
        identity={'epoch':'a'}; owner={'address':'169.254.174.41','runtime_identity':identity}
        row={'ifname':'lo','addr_info':[{'local':'169.254.174.41','prefixlen':32,'label':'lo:tproxy'}]}
        self.assertTrue(bridge.verify_address([row],'169.254.174.41',owner,identity))
        for bad in ({**row,'ifname':'eth0'}, {**row,'addr_info':[{'local':'169.254.174.41','prefixlen':24,'label':'lo:tproxy'}]}):
            with self.assertRaises(GuardError):bridge.verify_address([bad],'169.254.174.41',owner,identity)
        with self.assertRaises(GuardError):bridge.verify_address([row],'169.254.174.41',owner,{'epoch':'b'})

if __name__=='__main__':unittest.main()
