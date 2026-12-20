"""Linux release smoke test in a fresh directory on the GitHub runner."""
import os
import socket
import subprocess
from pathlib import Path


def test_foreground():
    home = Path('/etc/XMPlus')
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.path.lexists(home):
        raise RuntimeError('This test requires a clean GitHub runner')
    subprocess.run(['sudo','mkdir',str(home)],check=True)
    subprocess.run(['sudo','chown',str(os.getuid()),str(home)],check=True)
    os.umask(0o077)
    binary = Path('xmplus').resolve(strict=True)
    (home/'.panel.json').write_text('{"origin":"https://panel.test","key":"test-only"}')
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
        sock.bind(str(home/'notify'))
        sock.settimeout(12)
        env = dict(os.environ, NOTIFY_SOCKET=str(home/'notify'))
        (home/'config.yml').write_text(
            '# XMPlus managed host. Edit settings here, then restart the affected nodes.\n'
            'Log: {Level: warning}\nNodes: []\n')
        for config in ('config.yml',str(home/'config.yml')):
            with subprocess.Popen([str(binary),'-c',config],cwd=home,env=env) as proc:
                try:
                    assert sock.recv(256)==b'READY=1'
                    assert not (home/'host.py').exists()
                    other = subprocess.run([str(binary),'-c','config.yml'],cwd=home,
                                           capture_output=True,timeout=5)
                    assert other.returncode and b'already running' in other.stderr
                finally:
                    proc.terminate()
                    assert proc.wait(timeout=10)==0


if __name__ == '__main__':
    test_foreground()
