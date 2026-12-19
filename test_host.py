import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import install


def test_workers():
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        install.HOME = home
        (home/'.panel.json').write_text(json.dumps(dict(origin='https://panel.test',key='test-key')))
        binary = home/'XMPlus'
        binary.write_text('#!'+sys.executable+'\nimport os,time,pathlib\n'
                          'assert os.environ["XMPLUS_PANEL_KEY"]=="test-key"\n'
                          'pathlib.Path(".ready").write_text(str(os.getpid()))\ntime.sleep(60)\n')
        binary.chmod(0o700)
        for node in [1,2]:
            folder = home/str(node)
            folder.mkdir()
            api = dict(ApiHost='https://panel.test', NodeID=node)
            (folder/'config.yml').write_text(json.dumps(dict(Nodes=[dict(ApiConfig=api)])))
        supervisor = subprocess.Popen([sys.executable,'-c',
            'import install as i,sys; i.HOME=i.Path(sys.argv[1]); i.HOST=i.HOME/".panel.json"; '
            'i.BIN=i.HOME/"XMPlus"; i.serve()',temp],cwd=Path(__file__).parent)
        try:
            install.worker('start',1)
            first = (home/'1/.ready').read_text()
            install.worker('start',2)
            install.worker('restart',2)
            install.worker('stop',2)
            assert first == (home/'1/.ready').read_text()
            assert not (home/'2/.running').exists()
            install.worker('stop',1)
        finally:
            supervisor.terminate()
            supervisor.wait()


if __name__ == '__main__':
    test_workers()
