import itertools
import pathlib
import signal
import sys
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from tproxy import health

class ProbeTest(unittest.TestCase):
    def test_status_and_timing_are_parsed_without_response_body(self):
        response=type('Response',(),{'stdout':'200\t4.25','returncode':0})()
        with patch.object(health,'execute',return_value=response) as execute:
            result=health.probe('/usr/bin/curl','https://example.com/',True)
        self.assertTrue(result['ok']);self.assertEqual(result['seconds'],4.25)
        argv=execute.call_args.args[0]
        self.assertIn('/dev/null',argv);self.assertIn('10',argv);self.assertIn('20',argv)
        self.assertNotIn('--insecure',argv)

    def test_failed_http_is_observation_only_and_lease_still_renews(self):
        handlers={};renewals=[]
        class Future:
            def done(self):return True
            def result(self):return [{'ok':False,'curl_exit':28,'http':'000'}]
        class Pool:
            def __init__(self,**kwargs):pass
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def map(self,*args):return []
            def submit(self,*args):return Future()
        with tempfile.TemporaryDirectory() as directory:
            meta=pathlib.Path(directory)/'prepared.json';meta.write_text('{"signatures":{}}')
            class RT:
                c={'lease_seconds':60,'interval_seconds':2,'local_checks':[],'public_checks':['https://example.com/'],'listen_port':12446,'failure_threshold':2}
                bin={'curl':'/usr/bin/curl'}
                def lock(self):return nullcontext()
                def apply(self,*args):pass
                def cleanup(self):self.cleaned=True
                def signatures(self):return {}
                def cmd(self,*args,**kwargs):return type('Response',(),{'stdout':'listener'})()
                def renew(self):
                    renewals.append(True)
                    if len(renewals)==2:handlers[signal.SIGTERM](None,None)
            rt=RT();rt.meta=meta
            with patch.object(health.signal,'signal',side_effect=lambda s,f:handlers.update({s:f})),patch.object(health,'notify'),patch.object(health.concurrent.futures,'ThreadPoolExecutor',Pool),patch.object(health.time,'sleep'),patch.object(health.time,'monotonic',side_effect=itertools.count(100,1)):
                health.supervise(rt)
            self.assertEqual(len(renewals),2);self.assertTrue(rt.cleaned)

if __name__=='__main__':unittest.main()
