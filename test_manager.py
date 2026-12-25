"""Offline checks for the two-stage installer and maintenance commands."""
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch, call

import install as i

CANDIDATE_VERSION = ('XMPlus '+i.RELEASE.split('/')[-2]+'+xray').encode()


class Manager(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        home = root/'etc'
        # Use a separate binary name on case-insensitive test filesystems.
        self.root = root
        for name, value in dict(HOME=home, UNIT=root/'XMPlus.service',
                                BIN=root/'bin/engine', SCRIPT=home/'host.py',
                                HOST=home/'.panel.json').items():
            self.mock(i, name, new=value)
        self.run_cmd = self.mock(subprocess, 'run')
        self.run_cmd.return_value.returncode = 1
        self.system = self.mock(i, 'system')
        self.download = self.mock(i, 'download', side_effect=self.bundle)

    def mock(self, obj, name, **options):
        context = patch.object(obj, name, **options)
        self.addCleanup(context.stop)
        return context.start()

    def bundle(self, temp, release=i.RELEASE):
        path = Path(temp)
        for name in i.DEFAULTS+i.GEODATA:
            (path/name).write_bytes(b'data')
        with zipfile.ZipFile(path/'release.zip','w') as archive:
            archive.write('install.py','install.py')
        candidate = path/'XMPlus'
        candidate.write_bytes(b'engine')
        return candidate

    def setup_panel(self):
        self.run_cmd.return_value = subprocess.CompletedProcess([],0,b'{"server":{}}')
        with patch('builtins.input',side_effect=['https://panel.test','12']), \
                patch('getpass.getpass',return_value='test-only'):
            i.configure()

    def test_unattended_install_and_repeat(self):
        with patch('builtins.input',side_effect=AssertionError('unexpected prompt')), \
                patch('getpass.getpass',side_effect=AssertionError('unexpected password')), \
                patch.object(i,'update') as upgrade, patch('builtins.print') as output:
            i.install_host()
            output.assert_called_with('XMPlus is installed. Run xmplus to manage your nodes.')
            self.assertFalse(i.SCRIPT.exists())
            i.UNIT.write_text(i.LEGACY_SERVICE)
            i.SCRIPT.write_text('earlier release')
            i.install_host()
            self.assertEqual(i.SCRIPT.read_text(),'earlier release')
            upgrade.assert_not_called()
            self.assertFalse(i.HOST.exists())
            self.assertEqual(self.download.call_count,1)
            self.system.assert_called_once_with('daemon-reload')
            self.assertEqual(self.run_cmd.call_args_list, [call(['systemctl','cat',i.UNIT.name],stdout=subprocess.DEVNULL),
                                                      call([str(i.BIN),'config-sync'],check=True)])
            i.install_host(upgrade=True)
            upgrade.assert_called_once_with(i.RELEASE)

    def test_setup_and_repeat(self):
        i.bootstrap()
        self.assertFalse(i.HOST.exists())
        self.assertTrue(i.BIN.with_name('xmplus').is_symlink())
        self.system.assert_called_once_with('daemon-reload')
        (i.HOME/'rulelist').write_text('custom')
        i.bootstrap()
        self.assertEqual(self.download.call_count,1)
        self.setup_panel()
        self.assertEqual(i.HOST.stat().st_mode & 0o777,0o600)
        self.assertEqual(json.loads(i.HOST.read_text())['origin'],'https://panel.test')
        self.assertNotIn('test-only',str([c.args for c in self.run_cmd.call_args_list]))
        self.run_cmd.assert_called_with([str(i.BIN),'config-sync'],check=True)
        i.bootstrap()
        self.assertEqual((i.HOME/'rulelist').read_text(),'custom')
        self.assertFalse((i.HOME/'12').exists())
        self.system.assert_has_calls([call('enable',i.UNIT.name),call('restart',i.UNIT.name)])

    def test_key_change_rollback(self):
        i.bootstrap()
        self.setup_panel()
        previous = i.HOST.read_bytes()
        self.run_cmd.reset_mock()
        self.system.side_effect = [None, RuntimeError(), None]
        with patch('builtins.input',side_effect=['','12','y']), patch.object(i,'backup'), \
                patch('getpass.getpass',return_value='rotated'), self.assertRaises(RuntimeError):
            i.configure()
        self.assertEqual(i.HOST.read_bytes(),previous)
        self.assertEqual(self.run_cmd.call_args_list[-2:], [call([str(i.BIN),'config-sync'],check=True)]*2)

    def test_wrong_key(self):
        i.bootstrap()
        with patch('builtins.input',side_effect=['https://panel.test','12']), \
                patch('getpass.getpass',return_value='wrong'), self.assertRaises(i.PanelError):
            i.configure()
        self.assertFalse(i.HOST.exists())
        self.assertTrue((i.HOME/'.unconfigured').exists())

    def test_rollback(self):
        i.bootstrap()
        self.setup_panel()
        i.BIN.write_bytes(b'previous')
        i.UNIT.write_text(i.LEGACY_SERVICE)
        i.SCRIPT.write_bytes(b'old supervisor')
        original = i.SCRIPT.read_bytes()
        self.system.side_effect = [None,RuntimeError(),None,None]
        with patch.object(i,'backup'), patch.object(subprocess,'check_output',
                return_value=CANDIDATE_VERSION), self.assertRaises(RuntimeError):
            i.update(i.RELEASE)
        self.assertEqual(i.BIN.read_bytes(),b'previous')
        self.assertEqual(i.SCRIPT.read_bytes(),original)
        self.assertEqual(i.UNIT.read_text(),i.LEGACY_SERVICE)

    def test_native_migration(self):
        i.bootstrap()
        self.setup_panel()
        self.assertFalse(i.SCRIPT.exists())
        self.assertIn("ExecStart=/usr/local/bin/xmplus -c /etc/XMPlus/config.yml", i.UNIT.read_text())
        i.UNIT.write_text(i.LEGACY_SERVICE)
        i.SCRIPT.write_bytes(b'old supervisor')
        cfg = i.HOME/'config.yml'
        cfg.write_bytes(b'private YAML')
        with patch.object(i,'backup'), patch.object(subprocess,'check_output',
                side_effect=[b'XMPlus v1.4.0-custom.20+xray', CANDIDATE_VERSION]):
            i.install_host(upgrade=True)
        self.assertFalse(i.SCRIPT.exists())
        self.assertEqual(i.UNIT.read_text(),i.SERVICE)
        self.assertEqual(cfg.read_bytes(),b'private YAML')
        self.system.assert_has_calls([call('daemon-reload'),call('restart',i.UNIT.name)])
        i.check_host()

    def test_failed_install(self):
        self.system.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            i.bootstrap()
        self.assertFalse(i.BIN.exists())
        self.assertEqual(list(i.HOME.iterdir()),[])
        self.download.side_effect = OSError('download interrupted')
        with self.assertRaises(OSError):
            i.bootstrap()
        self.assertFalse(i.SCRIPT.exists())

    def test_shared_registration(self):
        i.bootstrap()
        self.setup_panel()
        folder=i.HOME/'42'
        folder.mkdir()
        (folder/'.shared').touch()
        cfg=folder/'config.yml'
        api=dict(NodeID=42,ApiHost=json.loads(i.HOST.read_bytes())['origin'],ApiKey='xm3_'+'a'*64)
        ctrl=dict(RoutingToken='b'*64,VLESSDecryption='none',CertConfig={'CertFile':'42.crt'})
        cfg.write_text(json.dumps(dict(Nodes=[dict(ApiConfig=api,ControllerConfig=ctrl)])))
        raw=cfg.read_bytes()
        previous={}
        i.migrate_registrations(previous)
        self.assertEqual(previous[cfg],raw)
        entry=json.loads(cfg.read_bytes())['Nodes'][0]
        self.assertNotIn('ApiKey',entry['ApiConfig'])
        self.assertNotIn('RegistrationID',entry['ApiConfig'])
        del ctrl['RoutingToken']
        self.assertEqual(entry['ControllerConfig'],ctrl)
        again={}
        i.migrate_registrations(again)
        self.assertFalse(again)
        entry['ApiConfig']['RegistrationID']='ref_'+'c'*64
        cfg.write_text(json.dumps(dict(Nodes=[entry])))
        i.migrate_registrations(again)
        self.assertNotIn('RegistrationID',cfg.read_text())

    def test_backup(self):
        i.bootstrap()
        self.setup_panel()
        dest = self.root/'backup'
        dest.mkdir()
        with patch('tempfile.mkdtemp', return_value=str(dest)):
            i.backup()
        with i.tarfile.open(dest/'configuration.tar.gz') as archive:
            self.assertIn('.panel.json',archive.getnames())
            self.assertNotIn('geoip.dat',archive.getnames())

    def vendor(self):
        self.mock(i, 'VENDOR_BIN', new=self.root/'vendor/XMPlus')
        self.mock(i, 'BACKUP_ROOT', new=self.root)
        i.VENDOR_BIN.parent.mkdir()
        i.HOME.mkdir()
        self.original = b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00path\tgithub.com/XMPlusDev/XMPlus\n'
        i.VENDOR_BIN.write_bytes(self.original)
        i.UNIT.write_text(f'[Service]\nWorkingDirectory={i.VENDOR_BIN.parent}/\n'
                          f'ExecStart={i.VENDOR_BIN} --config {i.HOME}/config.yml\n')
        (i.HOME/'config.yml').write_bytes(b'Nodes:\n  - ApiConfig: {NodeID: 308}\n')
        (i.HOME/'route.json').write_bytes(b'custom')
        self.mock(subprocess, 'check_output', return_value=CANDIDATE_VERSION)
        self.mock(i.time, 'sleep')
        self.state = self.mock(i, 'vendor_state', side_effect=[11,11,12,12])

    def test_vendor_systemd_state(self):
        state = f'FragmentPath={i.UNIT}\nDropInPaths=\nNeedDaemonReload=no\nActiveState=active\nMainPID=23\n'
        with patch.object(subprocess, 'check_output', return_value=state.encode()) as show, \
                patch.object(Path, 'samefile', return_value=True) as same:
            self.assertEqual(i.vendor_state(), 23)
            same.assert_called_once_with('/proc/23/exe')
            same.return_value = False
            with self.assertRaises(i.PanelError):
                i.vendor_state()
            show.return_value = state.replace('DropInPaths=', 'DropInPaths=/override.conf').encode()
            with self.assertRaisesRegex(i.PanelError, 'overrides'):
                i.vendor_state()

    def test_vendor_install(self):
        self.vendor()
        snapshot = {p:p.read_bytes() for p in [i.UNIT,*i.HOME.iterdir()]}
        i.install_host()
        self.assertEqual(i.VENDOR_BIN.read_bytes(), b'engine')
        self.assertEqual(snapshot, {p:p.read_bytes() for p in [i.UNIT,*i.HOME.iterdir()]})
        self.assertFalse(i.BIN.exists())
        self.system.assert_called_once_with('restart', i.UNIT.name)
        backup, = self.root.glob('xmplus-direct-*')
        self.assertEqual((backup/'XMPlus').read_bytes(), self.original)
        self.assertEqual((backup/'config/config.yml').read_bytes(),snapshot[i.HOME/'config.yml'])

    def test_vendor_restart_loop(self):
        self.vendor()
        self.state.side_effect = [11,11,12,13]
        with self.assertRaisesRegex(i.PanelError, 'restored'):
            i.install_host()
        self.assertEqual(i.VENDOR_BIN.read_bytes(), self.original)
        self.assertEqual(self.system.call_args_list, [call('restart',i.UNIT.name),
            call('reset-failed',i.UNIT.name),call('restart',i.UNIT.name)])

    def test_direct_repeat_and_upgrade_inactive(self):
        self.vendor()
        i.VENDOR_BIN.write_bytes(self.original+b'v1.4.0-custom.34+xray')
        i.install_host()
        self.download.assert_not_called()
        self.state.side_effect = [None,None]
        i.install_host(upgrade=True)
        self.system.assert_not_called()
        self.assertEqual(i.VENDOR_BIN.read_bytes(), b'engine')

    def test_vendor_guards(self):
        self.vendor()
        for data in (b'foreign', self.original+b'v1.4.0-custom.99999999+xray'):
            i.VENDOR_BIN.write_bytes(data)
            with self.assertRaises(i.PanelError):
                i.install_host(upgrade=True)
        i.VENDOR_BIN.write_bytes(self.original)
        i.UNIT.write_text(i.UNIT.read_text()+'ExecStart=/other\n')
        with self.assertRaises(i.PanelError):
            i.install_host()
        self.download.assert_not_called()
        self.system.assert_not_called()

    def test_foreign_binary(self):
        i.BIN.parent.mkdir()
        i.BIN.write_bytes(b'other')
        with self.assertRaises(i.PanelError):
            i.bootstrap()
        self.assertEqual(i.BIN.read_bytes(),b'other')


if __name__ == '__main__':
    unittest.main()
