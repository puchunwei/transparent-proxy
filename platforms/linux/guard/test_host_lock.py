import unittest
import host_lock

class Rules(unittest.TestCase):
 def test_historical_mode_aliases_share_transparent_lock_and_reject_protected_only(self):
  config={'proxy_ips':['198.18.0.9'],'proxy_port':18443}
  default=host_lock.render(config)
  for mode in ('legacy','transparent'):
   with self.subTest(mode=mode):
    self.assertEqual(host_lock.render({**config,'docker_mode':mode}),default)
    with self.assertRaises(ValueError):
     host_lock.render({**config,'docker_mode':mode},protected_only=True)
  for mode in ('explict','',None,True):
   with self.subTest(mode=mode),self.assertRaises(ValueError):
    host_lock.render({**config,'docker_mode':mode})

 def test_forward_no_public_escape(self):
  s=host_lock.render({'proxy_ips':['203.0.113.10'],'proxy_port':20443})
  forward=s.split('chain forward')[1]
  self.assertIn('priority -10',forward)
  self.assertIn('ct direction reply',forward)
  self.assertNotIn('ct state established',s)
  self.assertNotIn('ct status dnat',s)
  self.assertNotIn('11.0.0.0/8',forward)
  self.assertIn('counter name denied_forward',forward)
 def test_output_captured_only_loopback(self):
  s=host_lock.render({'proxy_ips':['203.0.113.10'],'proxy_port':20443})
  output=s.split('chain output')[1].split('chain postrouting')[0]
  postrouting=s.split('chain postrouting')[1].split('chain forward')[0]
  self.assertIn('meta mark 0x6101 accept',output)
  self.assertIn('type filter hook postrouting priority -10',postrouting)
  self.assertIn('meta mark 0x6101 oifname "lo" accept',postrouting)
  self.assertNotIn('meta mark 0x6101 accept',postrouting)
  self.assertIn('counter name denied_host drop',postrouting)
  # Real platform TCP data becomes ct INVALID, so validate the packet before
  # rewrite and carry a dedicated per-packet approval mark to POSTROUTING.
  self.assertIn('meta mark 0x6104 counter name denied_host drop',output)
  self.assertIn('meta mark 0x6102 ip daddr @upstream4 tcp dport 20443 meta mark set 0x6104 accept',output)
  self.assertIn('meta mark 0x6104 accept',postrouting)
  self.assertNotIn('meta mark 0x6104 accept',output)
  self.assertNotIn('ct original',s)
  self.assertNotIn('meta mark 0x6102 accept',s)
 def test_reject_injected_ips(self):
  with self.assertRaises(ValueError): host_lock.render({'proxy_ips':['1.1.1.1; accept'],'proxy_port':20443})

 def test_additional_upstream_preserves_exact_ip_port_pairs(self):
  rules=host_lock.render({'proxy_ips':['203.0.113.10'],'proxy_port':20443,
   'additional_proxy_endpoints':[{'address':'1.1.1.2','port':443}]})
  self.assertIn('1.1.1.2 . 443',rules)
  self.assertIn('type ipv4_addr . inet_service',rules)
  self.assertIn('meta mark 0x6102 ip daddr . tcp dport @additional_upstream_tcp4 meta mark set 0x6104 accept',rules)
  self.assertIn('meta mark 0x6102 ip daddr @upstream4 tcp dport 20443 meta mark set 0x6104 accept',rules)
  self.assertNotIn('9.9.9.9',rules)
  self.assertNotIn('1.1.1.2',host_lock.render({'proxy_ips':['203.0.113.10'],'proxy_port':20443}))

 def test_additional_upstreams_reject_unsafe_shapes_and_duplicates(self):
  for endpoints in [None,{},[{'address':'1.1.1.1','port':True}],
   [{'address':'1.1.1.1','port':0}],[{'address':'1.1.1.1','port':65536}],
   [{'address':'1.1.1.1; accept','port':443}],[{'address':'127.0.0.1','port':443}],
   [{'address':'1.1.1.1','port':443,'extra':True}],
   [{'address':'1.1.1.1','port':443}]*2]:
   with self.subTest(endpoints=endpoints),self.assertRaises(ValueError):
    host_lock.render({'proxy_ips':['203.0.113.10'],'proxy_port':20443,'additional_proxy_endpoints':endpoints})

 def test_management_is_exact_ip_port_and_approved_only_at_output(self):
  s=host_lock.render({'proxy_ips':['203.0.113.10'],'proxy_port':20443,
   'management_tcp':[{'address':'198.18.0.9','port':443}]})
  self.assertIn('198.18.0.9 . 443',s)
  self.assertIn('ip daddr . tcp dport @management_tcp4 meta mark set 0x6105 accept',s)
  output=s.split('chain output')[1].split('chain postrouting')[0]
  self.assertIn('meta mark 0x6105 counter name denied_host drop',output)
  self.assertNotIn('meta mark 0x6105 accept',output)

if __name__=='__main__':unittest.main()
