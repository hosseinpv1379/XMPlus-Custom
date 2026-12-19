"""Check the real Actions archive, or use a local data-only fixture."""
from pathlib import Path
import tempfile
import zipfile
import hashlib
import install


def test_bundle():
    script = Path('install.py').read_bytes()
    assert hashlib.sha256(script).hexdigest() in Path('install.sh').read_text()
    assert install.RELEASE.rsplit('/',1)[0] in Path('install.sh').read_text()
    assert install.RELEASE in Path('README.md').read_text()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        archive = Path('XMPlus-linux-amd64.zip')
        if archive.exists():
            checksums = Path('SHA256SUMS').read_text()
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
