"""Check the real Actions archive, or use a local data-only fixture."""
from pathlib import Path
import tempfile
import zipfile
import hashlib
import re
import subprocess
import install


def test_bundle():
    version = Path('internal/release/version.go').read_text()
    tag = re.search(r'^const Tag = "(v1[.]4[.]0-custom[.][0-9]+)"$', version, re.M)[1]
    base = 'https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/' + tag
    assert install.RELEASE == base + '/XMPlus-linux-amd64.zip', 'Python installer points to a different release'
    assert 'release='+base in Path('install.sh').read_text().splitlines(), 'Shell installer points to a different release'
    assert hashlib.sha256(Path('install.sh').read_bytes()).hexdigest() in Path('README.md').read_text()
    script = Path('install.py').read_bytes()
    assert hashlib.sha256(script).hexdigest() in Path('install.sh').read_text()
    assert install.RELEASE.rsplit('/',1)[0] in Path('install.sh').read_text()
    assert install.RELEASE in Path('README.md').read_text()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        archive = Path('XMPlus-linux-amd64.zip')
        if archive.exists():
            checksums = Path('SHA256SUMS').read_text()
            with zipfile.ZipFile(archive) as built:
                for name in ('install.sh','install.py'):
                    assert built.read(name)==Path(name).read_bytes()
            output = subprocess.check_output(['./XMPlus-linux-amd64','version'],text=True)
            assert tag+'+' in output, 'Binary version does not match installer'
            install.VENDOR_BIN = Path('XMPlus-linux-amd64')
            assert install.vendor_version() == int(tag.split('.')[-1])
            expected = hashlib.sha256(Path('XMPlus-linux-amd64').read_bytes()).digest()
        else:
            archive = root/'fixture.zip'
            expected = hashlib.sha256(b'fixture').digest()
            with zipfile.ZipFile(archive,'w') as z:
                z.writestr('XMPlus',b'fixture')
                for name in install.DEFAULTS:
                    z.write(Path('files')/name,name)
                for name in install.GEODATA:
                    z.writestr(name,b'202612182203')
            checksums = hashlib.sha256(archive.read_bytes()).hexdigest()+'  XMPlus-linux-amd64.zip'
        try:
            install.unpack_release(archive, 'invalid', root)
            raise AssertionError('Invalid checksum accepted')
        except install.PanelError:
            pass
        binary = install.unpack_release(archive, checksums, root)
        assert hashlib.sha256(binary.read_bytes()).digest() == expected
        home = root/'etc'
        home.mkdir()
        created = []
        install.install_assets(root,home,created)
        assert len(created) == 9
        for name in install.DEFAULTS:
            target = 'config.yml.example' if name == 'config.yml' else name
            assert (home/target).read_bytes() == (Path('files')/name).read_bytes()
        (home/'rulelist').write_text('custom')
        install.install_assets(root,home,created)
        assert (home/'rulelist').read_text() == 'custom'
        (home/'geosite.dat').unlink()
        try:
            install.install_assets(root,home,created)
            raise AssertionError('Incomplete pair accepted')
        except install.PanelError:
            pass


if __name__ == '__main__':
    test_bundle()
    print('Release archive and asset installation checks passed')
