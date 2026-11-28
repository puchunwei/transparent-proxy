import importlib.util
import pathlib
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from tproxy.config import validate
from tproxy.service import NAMES,units,MARKER
BASE=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('installer',BASE/'install.py');installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer)

class InstallTest(unittest.TestCase):
    def test_units_and_launcher_use_device_config_without_shell_expansion(self):
        result=units('/etc/transparent-proxy/config.json',validate({}))
        self.assertEqual(set(result),set(NAMES))
        for name,body in result.items():
            self.assertNotIn('atlas',name);self.assertTrue(body.startswith(MARKER));self.assertIn('/etc/transparent-proxy/config.json',body)
        self.assertIn('ExecStopPost=',result['transparent-proxy'])
        self.assertIn('BindsTo=transparent-proxy-xray.service',result['transparent-proxy'])
        self.assertIn('RuntimeMaxSec=87000',result['transparent-proxy-observe'])
        self.assertNotIn('WantedBy',result['transparent-proxy-observe'])

    def test_unmanaged_deployment_is_refused_before_writes(self):
        foreign=pathlib.Path('/etc/systemd/system/transparent-proxy.service')
        def exists(path):return path==foreign
        with patch.object(installer,'load',return_value=validate({})),patch.object(installer,'verify_manifest',return_value=None),patch.object(installer,'check_parent'),patch.object(pathlib.Path,'exists',exists),patch.object(pathlib.Path,'is_symlink',return_value=False),patch.object(installer,'replace') as replace:
            with self.assertRaisesRegex(installer.Error,'unmanaged'):installer.install(pathlib.Path('/etc/transparent-proxy/config.json'),True)
            replace.assert_not_called()

if __name__=='__main__':unittest.main()
