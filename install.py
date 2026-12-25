"""Install XMPlus unattended or manage nodes under a single systemd service."""
import fcntl
import getpass
import time
import hashlib
import mmap
import shutil
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import tarfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit


class PanelError(RuntimeError):
    pass


def call(base, node, token, action, **data):
    if not (token=='' and action in ('import','remove') and data.get('shared')) and not re.fullmatch(r'[0-9a-f]{64}', token):
        raise PanelError(f'{action}: invalid token format')
    url = f'{base}/api/install/{node}/{action}'
    # Keep both the one-time token and node credential out of process arguments.
    headers = ['Content-Type: application/json', 'Accept: application/json',
               'Cache-Control: no-store', 'X-XM-Install: ' + token]
    key = data.pop('api', None)
    if data.pop('shared',False):
        panel = json.loads(HOST.read_bytes())
        if panel['origin'] != base or not base.startswith('https://') or not re.fullmatch('[!-~]+',panel['key']):
            raise PanelError('Invalid shared panel settings')
        headers.append('X-XM-Panel-Key: '+panel['key'])
    elif key is not None:
        if not re.fullmatch(r'xm3_[a-f0-9]{64}', key):
            raise PanelError(f'{action}: expected local Custom 3 node credentials')
        headers.append('X-XM-Node-Key: ' + key)
    options = ['header = ' + json.dumps(h) for h in headers]
    options.append('data = ' + json.dumps(json.dumps(data, separators=(',', ':'))))
    proc = subprocess.run(['curl', '-q', '--silent', '--proto', '=https',
                           '--max-time', '25', '--connect-timeout', '10',
                           '--max-filesize', '65536', '--config', '-',
                           '--write-out', '\n%{http_code}', '--url', url],
                          input=('\n'.join(options)+'\n').encode(), stdout=subprocess.PIPE)
    body, _, code = proc.stdout.rpartition(b'\n')
    if proc.returncode:
        raise PanelError(f'{action}: curl error {proc.returncode}')
    try:
        reply = json.loads(body)
    except (ValueError, UnicodeError):
        reply = None
    if not isinstance(reply, dict):
        raise PanelError(f'{action}: HTTP {code.decode()} (unexpected response, check proxy and panel routes)')
    if code != b'200' or reply.get('node') != node:
        error = reply.get('error')
        if error not in ('upgrade','import_first','sodium','master','key_mismatch','disabled','denied','expired','node_key','changed','key','state',
                         'storage','json','size','public','node','invalid_ticket'):
            error = 'unexpected_response'
        raise PanelError(f'{action}: HTTP {code.decode()} ({error})')
    return reply


def write(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


def check_ports(ticket):
    ip = ticket['ip']
    start, end = [int(x) for x in (ticket['port'].split('-')[0], ticket['port'].split('-')[-1])]
    if not 1 <= start <= end <= 65535:
        raise ValueError('invalid_port')
    for port in range(start, end+1):
        for proto in ticket['network'].split(','):
            family = socket.AF_INET6 if ':' in ip else socket.AF_INET
            with socket.socket(family, {'tcp': socket.SOCK_STREAM, 'udp': socket.SOCK_DGRAM}[proto]) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, int(proto == 'tcp'))
                try:
                    sock.bind((ip, port))
                    if proto == 'tcp':
                        sock.listen(1)
                except OSError as e:
                    code = 'port_busy' if e.errno == 98 else 'bind_failed'
                    raise ValueError(f'{code}:{proto}:{port}') from e


def run(base, node, token, root=Path('/')):
    if urlsplit(base).scheme != 'https' or node < 1:
        raise ValueError('Invalid panel or node')
    service = f'XMPlus-{node}.service'
    binary = root / 'usr/local/bin' / f'XMPlus-{node}'
    cfg = root / 'etc/XMPlus' / str(node) / 'config.yml'
    shared = (cfg.parent/'.shared').is_file()
    if shared:
        service = UNIT.name
    if cfg.is_symlink() or not (root / 'etc/systemd/system' / service).is_file():
        raise ValueError('Expected a Custom 3 installation on this VPS')
    lock = (cfg.parent / '.apply.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    original = cfg.read_bytes()
    config = json.loads(original)
    entry, = config['Nodes']
    api = entry['ApiConfig']
    if api['ApiHost'] != base or api['NodeID'] != node:
        raise ValueError('Panel or node does not match local config')
    controller = entry['ControllerConfig']
    ticket = call(base, node, token, 'claim', shared=shared, api=api.get('ApiKey'), keyVersion='1')
    session = ticket['session']
    stopped = changed = False
    reason = 'setup_failed'
    def ctl(action):
        if shared:
            return worker(action,node)
        subprocess.run(['systemctl', action, service], check=True, timeout=200)
    try:
        reason = 'key_mismatch'
        local = controller.get('VLESSDecryption', 'none') or 'none'
        secret = ticket.get('decryption', 'none')
        public = ticket.get('public') or 'none'
        current = ticket.get('currentHash', '')
        if current:
            if hashlib.sha256(local.encode()).hexdigest() != current:
                raise PanelError('Local and stored keys differ. No changes made')
        elif local != 'none':
            raise PanelError('Existing local key is not registered. Import it first')
        if ticket['encrypt']:
            if not (re.fullmatch(r'mlkem768x25519plus\.native\.600s\.[a-zA-Z0-9_-]{43}', secret)
                    and re.fullmatch(r'mlkem768x25519plus\.native\.0rtt\.[a-zA-Z0-9_-]{43}', public)):
                raise PanelError('Missing managed pair. No changes made')
        elif secret != 'none' or public != 'none':
            raise PanelError('Inconsistent encryption settings')
        if secret != local:
            action = ticket.get('keyAction')
            if action != ('enable' if local == 'none' else 'disable' if secret == 'none' else 'rotate'):
                raise PanelError('Explicit key action required')
            if action in ('rotate', 'disable'):
                confirm(node, 'Changing encryption invalidates current client profiles.')
        if ticket['certMode'] == 'dns' and not controller.get('CertConfig', {}).get('CertEnv'):
            reason = 'dns_credentials'
            raise ValueError(reason)
        if ticket['certMode'] == 'file':
            for key in ('CertFile', 'KeyFile'):
                if not Path(controller['CertConfig'][key]).is_file():
                    reason = 'cert_missing'
                    raise ValueError(reason)
        changed = secret != controller.get('VLESSDecryption','none')
        if changed:
            write(cfg.with_suffix('.yml.previous'), original)
        reason = 'activation_failed'
        call(base, node, session, 'apply', shared=shared, api=api.get('ApiKey'), public=public)
        ctl('stop')
        stopped = True
        try:
            check_ports(ticket)
        except ValueError as exc:
            if re.fullmatch(r'(port_busy|bind_failed):(tcp|udp):\d+', str(exc)):
                reason = str(exc)
            raise
        if changed:
            controller['VLESSDecryption'] = secret
            write(cfg, json.dumps(config, indent=2).encode())
        reason = 'start_failed'
        ctl('start')
        ctl('is-active')
        ctl('enable')
    except BaseException:
        try:
            call(base, node, session, 'fail', reason=reason)
        except Exception as rollback:
            print('Panel rollback failed:', safe_message(rollback), file=sys.stderr)
        if stopped:
            try:
                if changed:
                    write(cfg, original)
                ctl('restart')
            except Exception:
                print('Service recovery failed. Check journalctl -u ' + service, file=sys.stderr)
        raise
    try:
        call(base, node, session, 'done')
    except Exception as exc:
        sys.exit('Service active, final panel confirmation failed: ' + safe_message(exc))
    print(service, 'updated')


RELEASE = 'https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.37/XMPlus-linux-amd64.zip'


def confirm(node, message):
    print(message, 'Type node ID', node, 'to confirm:', file=sys.stderr, flush=True)
    with open('/dev/tty') as tty:
        if tty.readline().strip() != str(node):
            raise PanelError('Cancelled')


DEFAULTS = ('config.yml', 'dns.json', 'route.json', 'inbound.json', 'outbound.json', 'rulelist')
GEODATA = ('geoip.dat', 'geosite.dat', 'geo-version')


def unpack_release(package, checksums, temp):
    digest = hashlib.sha256()
    with package.open('rb') as binary:
        for chunk in iter(lambda: binary.read(1048576), b''):
            digest.update(chunk)
    if digest.hexdigest()+'  XMPlus-linux-amd64.zip' not in checksums.splitlines():
        raise PanelError('Invalid release checksum')
    with zipfile.ZipFile(package) as archive:
        for name in ('XMPlus',) + DEFAULTS + GEODATA:
            info = archive.getinfo(name)
            if not 0 < info.file_size <= 256 * 1024 * 1024:
                raise PanelError('Invalid release member: '+name)
            with archive.open(info) as src, (temp/name).open('xb') as dst:
                shutil.copyfileobj(src, dst)
    if not re.fullmatch(rb'[0-9]{12,14}', (temp/'geo-version').read_bytes()):
        raise PanelError('Invalid geodata version')
    path = temp/'XMPlus'
    path.chmod(0o700)
    return path


def download(temp, release=RELEASE):
    temp = Path(temp)
    package = temp/'release.zip'
    curl = ['curl', '-qfsSL', '--proto', '=https', '--proto-redir', '=https',
            '--retry', '3', '--connect-timeout', '20', '--max-time', '600']
    print('Downloading XMPlus '+release.split('/')[-2]+'...')
    subprocess.run(curl+[release, '-o', str(package)], check=True)
    checksums = subprocess.check_output(curl+[release.rsplit('/',1)[0]+'/SHA256SUMS']).decode()
    return unpack_release(package, checksums, temp)


def install_assets(temp, home, created):
    # Preserve local configuration and never mix different geodata releases.
    pair = [home/'geoip.dat', home/'geosite.dat']
    if any(p.is_symlink() for p in pair) or any(p.exists() for p in pair) and not all(
            p.is_file() and p.stat().st_size for p in pair):
        raise PanelError('Back up the incomplete or linked geodata pair before installing')
    names = DEFAULTS if pair[0].exists() else DEFAULTS + GEODATA
    for name in names:
        target = home / {'config.yml':'config.yml.example', 'geo-version':'.geo-version'}.get(name,name)
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise PanelError('Unexpected asset path: '+str(target))
        if target.exists():
            if name == 'geo-version':
                raise PanelError('Found a geodata version without matching files')
            continue
        with (temp/name).open('rb') as src, target.open('xb') as dst:
            created.append(target)
            shutil.copyfileobj(src, dst)


HOME = Path('/etc/XMPlus')
BIN = Path('/usr/local/bin/XMPlus')
UNIT = Path('/etc/systemd/system/XMPlus.service')
SCRIPT = HOME/'host.py'
HOST = HOME/'.panel.json'
SERVICE = """[Unit]
Description=XMPlus managed nodes
After=network-online.target
Wants=network-online.target
[Service]
Type=notify
TimeoutStartSec=180
WorkingDirectory=/etc/XMPlus
ExecStart=/usr/local/bin/xmplus -c /etc/XMPlus/config.yml
Restart=always
RestartSec=3
UMask=0077
LimitNOFILE=1048576
NoNewPrivileges=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
"""


LEGACY_SERVICE = SERVICE.replace('ExecStart=/usr/local/bin/xmplus -c /etc/XMPlus/config.yml', 'ExecStart=/usr/bin/python3 -I /etc/XMPlus/host.py serve')


def clear(path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def worker(action, node):
    subprocess.run([str(BIN), 'worker', action, str(node)], check=True, timeout=380)


def system(*args):
    subprocess.run(['systemctl', *args], check=True, timeout=220)


def check_host():
    for path in (HOME, HOST, SCRIPT, BIN, UNIT):
        if path.is_symlink():
            raise PanelError('Linked installation path: '+str(path))
    if not (BIN.is_file() and UNIT.is_file() and
            (UNIT.read_text()==SERVICE or (UNIT.read_text()==LEGACY_SERVICE and SCRIPT.is_file()))):
        raise PanelError('Unrecognized installation. No files replaced')
    if HOST.exists() and (not HOST.is_file() or HOST.stat().st_mode & 0o077):
        raise PanelError('Panel settings must be a private file with mode 0600')
    if not HOST.exists() and (not (HOME/'.unconfigured').is_file() or any(HOME.glob('*/.shared'))):
        raise PanelError('Missing panel settings on an existing host. Restore the private backup')


def shortcut():
    link = BIN.with_name('xmplus')
    if not os.path.lexists(link):
        link.symlink_to(BIN)
    elif not link.is_symlink() or os.readlink(link)!=str(BIN):
        raise PanelError('Another program owns /usr/local/bin/xmplus. No files replaced')
    return 'xmplus'


def bootstrap():
    if HOME.is_symlink():
        raise PanelError('Invalid installation directory')
    HOME.mkdir(mode=0o700, exist_ok=True)
    if HOME.stat().st_uid!=os.geteuid() or HOME.stat().st_mode & 0o022:
        raise PanelError('XMPlus directory must be owned by root and not writable by others')
    BIN.parent.mkdir(parents=True, exist_ok=True)
    link = BIN.with_name('xmplus')
    if os.path.lexists(link) and (not link.is_symlink() or os.readlink(link)!=str(BIN)):
        raise PanelError('Another program owns /usr/local/bin/xmplus. No files replaced')
    if any(os.path.lexists(p) for p in (HOST, BIN, UNIT, SCRIPT, HOME/'.unconfigured')):
        check_host()
        return shortcut()
    if os.path.lexists(HOME/'config.yml'):
        raise PanelError('Existing /etc/XMPlus/config.yml. Back up the installation before switching to managed mode')
    if (any(HOME.glob('*/.shared')) or subprocess.run(
            ['systemctl','cat',UNIT.name], stdout=subprocess.DEVNULL).returncode == 0):
        raise PanelError('Existing XMPlus installation. No files replaced')
    with tempfile.TemporaryDirectory(dir=BIN.parent) as temp:
        path = download(temp)
        created = []
        try:
            install_assets(Path(temp), HOME, created)
            for target, content in [(UNIT, SERVICE.encode()),
                                    (HOME/'.unconfigured', b'')]:
                write(target, content)
                created.append(target)
            os.replace(path, BIN)
            created.append(BIN)
            system('daemon-reload')
            if not os.path.lexists(HOME/'config.yml'):
                subprocess.run([str(BIN),'config-sync'],check=True)
                created.append(HOME/'config.yml')
            return shortcut()
        except BaseException:
            for target in reversed(created):
                clear(target)
            raise


VENDOR_BIN = Path('/usr/local/XMPlus/XMPlus')
BACKUP_ROOT = Path('/root')


def vendor_version():
    # Inspect Go build metadata without executing an unknown local file.
    with VENDOR_BIN.open('rb') as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if data[:6] != b'\x7fELF\x02\x01' or data[18:20] != b'\x3e\x00' or data.find(
                b'path\tgithub.com/XMPlusDev/XMPlus\n') < 0:
            raise PanelError('Unknown XMPlus executable. No files replaced')
        match = re.search(rb'v1[.]4[.]0-custom[.]([0-9]+)\+xray', data)
        return int(match[1]) if match else None


def vendor_state():
    raw = subprocess.check_output(['systemctl', 'show', '--all', UNIT.name,
        '--property=FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,MainPID'], timeout=15)
    state = dict(line.split('=', 1) for line in raw.decode().splitlines() if '=' in line)
    if (state.get('FragmentPath') != str(UNIT) or state.get('DropInPaths') != ''
            or state.get('NeedDaemonReload') != 'no'):
        raise PanelError('Unexpected XMPlus service overrides or pending changes')
    if state['ActiveState'] == 'inactive':
        return None
    pid = int(state['MainPID'])
    if state['ActiveState'] != 'active' or pid <= 0 or not VENDOR_BIN.samefile('/proc/%d/exe' % pid):
        raise PanelError('XMPlus service is unstable or running a different binary')
    return pid


def replace_vendor(upgrade):
    cfg = HOME/'config.yml'
    for path in (VENDOR_BIN.parent, VENDOR_BIN, UNIT, HOME, cfg):
        if (path.is_symlink() or path.stat().st_uid != os.geteuid()
                or path.stat().st_mode & 0o022):
            raise PanelError('Unsafe installation path: '+str(path))
    if (not cfg.is_file() or not VENDOR_BIN.is_file() or not UNIT.is_file()
            or any(os.path.lexists(p) for p in (HOST, SCRIPT, HOME/'.unconfigured'))
            or any(HOME.glob('*/.shared'))):
        raise PanelError('Incomplete or mixed XMPlus installation. No files replaced')
    lines = UNIT.read_text().splitlines()
    def values(key):
        return [line.split('=', 1)[1].strip() for line in lines
                if '=' in line and line.split('=', 1)[0].strip() == key]
    if (values('WorkingDirectory') not in ([str(VENDOR_BIN.parent)], [str(VENDOR_BIN.parent)+'/'])
            or values('ExecStart') != [f'{VENDOR_BIN} --config {cfg}']):
        raise PanelError('Unexpected vendor service. No files replaced')
    current = vendor_version()
    tag = RELEASE.split('/')[-2]
    target = int(tag.split('.')[-1])
    if current is not None:
        if current > target:
            raise PanelError('Cannot downgrade XMPlus')
        if current == target or not upgrade:
            print('Direct installation preserved. Use --upgrade with a newer installer to update.')
            return
    pid = vendor_state()
    print('Detected direct XMPlus installation. Preserving service and configuration.')
    with tempfile.TemporaryDirectory(dir=VENDOR_BIN.parent) as temp:
        candidate = download(temp)
        if tag+'+' not in subprocess.check_output([str(candidate),'version'],timeout=15).decode():
            raise PanelError('Unexpected binary version')
        candidate.chmod(0o755)
        backup_dir = Path(tempfile.mkdtemp(prefix='xmplus-direct-', dir=BACKUP_ROOT))
        shutil.copy2(VENDOR_BIN, backup_dir/'XMPlus')
        shutil.copy2(UNIT, backup_dir/UNIT.name)
        shutil.copytree(HOME, backup_dir/'config', symlinks=True)
        print('Private backup:', backup_dir, flush=True)
        previous = Path(temp)/'previous'
        os.link(VENDOR_BIN, previous)
        if vendor_state() != pid:
            raise PanelError('Service changed during download. No files replaced')
        os.replace(candidate, VENDOR_BIN)
        if pid:
            try:
                system('restart', UNIT.name)
                started = vendor_state()
                time.sleep(10)
                if not started or started != vendor_state():
                    raise PanelError('XMPlus did not stay running')
            except BaseException as exc:
                os.replace(previous, VENDOR_BIN)
                system('reset-failed', UNIT.name)
                system('restart', UNIT.name)
                raise PanelError('Startup failed. Previous binary restored and restart requested') from exc
        print('Installed', tag, 'at', VENDOR_BIN, 'using the existing YAML configuration.')


def install_host(upgrade=False):
    if (UNIT.is_file() and not UNIT.is_symlink() and os.path.lexists(VENDOR_BIN)
            and str(VENDOR_BIN) in UNIT.read_text()):
        return replace_vendor(upgrade)
    existing = UNIT.exists()
    command = bootstrap()
    if existing:
        if upgrade:
            with (HOME/'.fleet.lock').open('a') as fleet:
                fcntl.flock(fleet,fcntl.LOCK_EX | fcntl.LOCK_NB)
                update(RELEASE)
        else:
            print('Existing installation preserved. Use --upgrade to update and restart active nodes.')
    print('XMPlus is installed. Run '+command+' to manage your nodes.')


def backup():
    directory = Path(tempfile.mkdtemp(prefix='xmplus-backup-',dir='/root'))
    archive = directory/'configuration.tar.gz'
    with tarfile.open(archive, 'x:gz') as out:
        for path in HOME.rglob('*'):
            if path.name in ('.running','.ready','geoip.dat','geosite.dat') or path.name.endswith('.lock'):
                continue
            if not path.is_symlink() and path.is_file():
                out.add(path,arcname=str(path.relative_to(HOME)),recursive=False)
    print('Private configuration backup:', archive)


def migrate_registrations(previous):
    for marker in HOME.glob('*/.shared'):
        folder = marker.parent
        cfg = folder/'config.yml'
        if not folder.name.isdecimal() or folder.is_symlink() or marker.is_symlink() or cfg.is_symlink():
            continue
        raw = cfg.read_bytes()
        doc = json.loads(raw)
        entry, = doc['Nodes']
        api = entry['ApiConfig']
        if not any(k in api for k in ('ApiKey','RegistrationID')) and 'RoutingToken' not in entry['ControllerConfig']:
            continue
        if api['NodeID']!=int(folder.name) or api['ApiHost']!=json.loads(HOST.read_bytes())['origin']:
            raise PanelError('Unexpected node registration')
        api.pop('RegistrationID',None)
        api.pop('ApiKey',None)
        entry['ControllerConfig'].pop('RoutingToken',None)
        previous[cfg]=raw
        write(cfg,json.dumps(doc,indent=2).encode())


def update(release=None):
    if not release:
        info = subprocess.check_output(['curl','-qfsS','--max-time','30',
            'https://api.github.com/repos/hosseinpv1379/XMPlus-Custom/releases/latest'])
        tag = json.loads(info)['tag_name']
        if not re.fullmatch(r'v1[.]4[.]0-custom[.][1-9][0-9]{0,7}',tag):
            raise PanelError('Incompatible release')
        release = RELEASE.rsplit('/',2)[0]+'/'+tag+'/XMPlus-linux-amd64.zip'
    tag = release.split('/')[-2]
    version = subprocess.check_output([str(BIN),'version'],timeout=15).decode()
    current = re.search(r'v1[.]4[.]0-custom[.]([0-9]+)',version)
    if not current or int(current[1])>int(tag.split('.')[-1]):
        raise PanelError('Cannot downgrade or replace an unknown version')
    with tempfile.TemporaryDirectory(dir=BIN.parent) as temp:
        candidate = download(temp,release)
        if tag+'+' not in subprocess.check_output([str(candidate),'version'],timeout=15).decode():
            raise PanelError('Unexpected binary version')
        with zipfile.ZipFile(Path(temp)/'release.zip') as archive:
            helper = archive.read('install.py')
        if release.encode() not in helper:
            raise PanelError('Incorrect installer version')
        compile(helper,'install.py','exec')
        active = subprocess.run(['systemctl','is-active','--quiet',UNIT.name]).returncode==0
        ready = [p for p in HOME.glob('*/.ready') if p.parent.name.isdecimal()]
        backup()
        previous_unit = UNIT.read_bytes()
        legacy = previous_unit == LEGACY_SERVICE.encode()
        config = HOME/'config.yml'
        if config.is_symlink():
            raise PanelError('Linked host configuration')
        previous_yaml = config.read_bytes() if config.exists() else None
        original = Path(temp)/'previous'
        os.link(BIN,original)
        registrations={}
        try:
            if any(HOME.glob('*/.shared')):
                if active:
                    system('stop',UNIT.name)
                migrate_registrations(registrations)
            os.replace(candidate,BIN)
            if legacy:
                write(UNIT,SERVICE.encode())
                system('daemon-reload')
            if previous_yaml is None or previous_yaml.startswith(b'# XMPlus managed host.'):
                subprocess.run([str(BIN),'config-sync'],check=True)
            if active:
                system('restart',UNIT.name)
                deadline = time.monotonic()+180
                while not all(p.is_file() for p in ready):
                    if time.monotonic()>deadline:
                        raise PanelError('Worker startup timed out')
                    time.sleep(1)
            if legacy:
                clear(SCRIPT)
        except BaseException:
            os.replace(original,BIN)
            for path,raw in registrations.items():
                write(path,raw)
            if legacy:
                write(UNIT,previous_unit)
                system('daemon-reload')
            if previous_yaml is None:
                clear(config)
            elif not config.exists() or config.read_bytes()!=previous_yaml:
                write(config,previous_yaml)
            if active:
                system('restart',UNIT.name)
            raise
        print('Installed',tag)


def configure():
    check_host()
    previous = HOST.read_bytes() if HOST.exists() else None
    origin = json.loads(previous)['origin'] if previous else ''
    base = input('HTTPS panel URL'+(' ['+origin+']' if origin else '')+': ').strip().rstrip('/') or origin
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',base):
        raise PanelError('Use the HTTPS panel origin without a path')
    if origin and origin!=base and any(HOME.glob('[0-9]*/config.yml')):
        raise PanelError('Remove existing nodes before changing panels')
    node = input('Existing node ID for API verification only: ').strip()
    if not re.fullmatch('[1-9][0-9]{0,9}',node) or int(node)>2147483647:
        raise PanelError('Invalid node ID')
    key = getpass.getpass('Panel API key: ').strip()
    if not re.fullmatch('[!-~]+',key):
        raise PanelError('Invalid API key')
    probe = subprocess.run(['curl','-qfsS','--proto','=https','--max-time','20','--header','@-',
                            base+'/api/server/'+node],input=('X-XM-Panel-Key: '+key+'\n').encode(),
                           stdout=subprocess.PIPE)
    try:
        payload = json.loads(probe.stdout) if not probe.returncode else None
    except ValueError:
        payload = None
    if not isinstance(payload,dict) or not isinstance(payload.get('server'),dict):
        raise PanelError('Check node ID, API key and Server API access')
    if previous:
        if input('Replace panel settings and restart all nodes? [y/N] ').strip().lower()!='y':
            return
        backup()
    write(HOST, json.dumps(dict(origin=base,key=key)).encode())
    try:
        subprocess.run([str(BIN),'config-sync'],check=True)
        system('enable',UNIT.name)
        system('restart',UNIT.name)
    except BaseException:
        if previous:
            write(HOST,previous)
            subprocess.run([str(BIN),'config-sync'],check=True)
            system('restart',UNIT.name)
        else:
            clear(HOST)
            system('disable','--now',UNIT.name)
        raise
    clear(HOME/'.unconfigured')
    print('Panel verified. Select Add nodes to connect node IDs.')


def prepare(base, node):
    if not HOST.exists():
        raise PanelError('Run xmplus and configure the panel first')
    check_host()
    if json.loads(HOST.read_bytes())['origin'] != base:
        raise PanelError('Shared installation belongs to another panel')
    system('enable','--now',UNIT.name)


def install(base, node, token, registered, root):
    if registered:
        confirm(node, 'Reinstalling replaces registration credentials and reuses managed VLESS keys.')
    prepare(base, node)
    if registered:
        token = call(base, node, token, 'fresh')['replacement']
    subprocess.run([str(BIN), 'install', base, str(node)], input=(token+'\n').encode(),
                   env=dict(os.environ, XMPLUS_SHARED='1'), check=True)


def migrate(base, node, directory, unit, binary):
    confirm(node, 'Move this node to the shared XMPlus service?')
    prepare(base, node)
    backup = Path(tempfile.mkdtemp(prefix='xmplus-legacy-',dir='/root'))
    try:
        system('disable','--now',unit.name)
        shutil.move(str(unit), str(backup/unit.name))
        shutil.move(str(binary), str(backup/binary.name))
        system('daemon-reload')
        worker('start', node)
    except BaseException:
        worker('stop', node)
        for path in (unit,binary):
            if (backup/path.name).exists():
                shutil.move(str(backup/path.name), str(path))
        system('daemon-reload')
        system('enable','--now',unit.name)
        raise
    print('Migrated node',node,'Legacy backup:',backup)


def remove(base, node, api, unit, directory, binary, root):
    confirm(node, f'Remove {unit.name} from this VPS? Panel record will be kept.')
    def ctl(*args, check=True):
        return subprocess.run(['systemctl', *args], check=check, timeout=200)
    enabled = ctl('is-enabled', unit.name, check=False).returncode == 0
    active = ctl('is-active', unit.name, check=False).returncode == 0
    backup = Path(tempfile.mkdtemp(prefix=f'XMPlus-{node}-', dir=str(root/'root')))
    moved = []
    try:
        ctl('disable', '--now', unit.name)
        for path in (unit, directory, binary):
            target = backup/path.name
            shutil.move(str(path), str(target))
            moved.append((target, path))
        ctl('daemon-reload')
        call(base, node, hashlib.sha256(api.encode()).hexdigest(), 'remove', api=api)
    except BaseException:
        print('Removal failed. Restoring from', backup, file=sys.stderr)
        for target, path in reversed(moved):
            shutil.move(str(target), str(path))
        ctl('daemon-reload')
        if enabled:
            ctl('enable', unit.name)
        if active:
            ctl('start', unit.name)
        raise
    print(unit.name, 'removed. Private backup:', backup)


def manage(base, node, mode, token, root=Path('/')):
    if mode not in ('existing', 'auto', 'remove', 'import', 'upgrade') or node < 1 or urlsplit(base).scheme != 'https':
        raise PanelError('Invalid command')
    directory = root/'etc/XMPlus'/str(node)
    unit = root/'etc/systemd/system'/f'XMPlus-{node}.service'
    binary = root/'usr/local/bin'/f'XMPlus-{node}'
    cfg = directory/'config.yml'
    with (root/'root'/f'.xmplus-{node}.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        shared = (directory/'.shared').is_file()
        if shared:
            unit, binary = UNIT, BIN
        if not any(os.path.lexists(p) for p in (directory, unit, binary)):
            if mode in ('remove', 'import', 'upgrade'):
                raise PanelError('Node is not installed on this VPS')
            return install(base, node, token, mode == 'existing', root)
        if (any(p.is_symlink() for p in (directory, unit, binary, cfg, directory/'.apply.lock'))
                or not all(p.is_file() for p in (unit, binary, cfg))):
            raise PanelError('Incomplete or linked installation. No files replaced')
        lines = unit.read_text().splitlines()
        expected = f'ExecStart=/usr/local/bin/XMPlus-{node} --config /etc/XMPlus/{node}/config.yml'
        if shared:
            expected = 'ExecStart=/usr/local/bin/xmplus -c /etc/XMPlus/config.yml'
        if [line for line in lines if line.startswith('ExecStart=')] != [expected]:
            raise PanelError('Unexpected systemd unit')
        entry, = json.loads(cfg.read_bytes())['Nodes']
        api = entry['ApiConfig']
        if api['NodeID'] != node or api['ApiHost'] != base or (not shared and not re.fullmatch(r'xm3_[a-f0-9]{64}',api.get('ApiKey',''))):
            raise PanelError('Panel or node does not match local config')
        if mode == 'upgrade':
            with (directory/'.apply.lock').open('a') as local:
                fcntl.flock(local, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if not shared:
                    return migrate(base,node,directory,unit,binary)
                print('Already using XMPlus.service. Use the panel update button.')
                return
        if mode == 'import':
            secret = entry['ControllerConfig'].get('VLESSDecryption', '')
            if not re.fullmatch(r'mlkem768x25519plus\.native\.600s\.[a-zA-Z0-9_-]{43}', secret):
                raise PanelError('Expected an existing Custom 3 VLESS key. No changes made')
            key = api.get('ApiKey','')
            call(base, node, '' if shared else hashlib.sha256(key.encode()).hexdigest(), 'import', shared=shared, api=key, decryption=secret)
            print(unit.name, 'existing pair verified and imported. Service unchanged.')
            return
        if mode == 'remove':
            with (directory/'.apply.lock').open('a') as local:
                fcntl.flock(local, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if shared:
                    confirm(node, 'Remove this node from the shared service?')
                    backup = Path(tempfile.mkdtemp(prefix='xmplus-removed-',dir='/root'))/str(node)
                    worker('stop',node)
                    try:
                        shutil.move(str(directory),str(backup))
                        call(base,node,'','remove',shared=True)
                    except BaseException:
                        if backup.exists():
                            shutil.move(str(backup),str(directory))
                        worker('start',node)
                        raise
                    if subprocess.run([str(BIN),'config-sync']).returncode:
                        print('Run xmplus config-sync to refresh the host YAML.')
                    print('Node removed. Private backup:',backup)
                    return
                return remove(base, node, api.get('ApiKey',''), unit, directory, binary, root)
        if mode != 'existing':
            raise PanelError('Existing local node is not registered. Check the panel before retrying')
        return run(base, node, token, root)


def safe_message(exc):
    return str(exc) if isinstance(exc, PanelError) else type(exc).__name__


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if len(sys.argv) == 1 or sys.argv[1:] == ['--upgrade']:
            if os.geteuid() or os.uname().sysname != 'Linux' or os.uname().machine != 'x86_64' or not Path('/run/systemd/system').is_dir():
                raise PanelError('Run as root on Linux AMD64 with systemd')
            with Path('/root/.xmplus-host.lock').open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                install_host(upgrade=len(sys.argv)==2)
            sys.exit(0)
        if len(sys.argv)==2 and sys.argv[1] in ('configure','backup','update'):
            if os.geteuid():
                raise PanelError('Run as root')
            with Path('/root/.xmplus-host.lock').open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                check_host()
                {'configure':configure, 'backup':backup, 'update':update}[sys.argv[1]]()
            sys.exit(0)
        # Older menu updaters replace their own script before restarting the old unit.
        if sys.argv[1:] == ['serve'] and Path(__file__)==SCRIPT:
            os.execv(str(BIN), [str(BIN), '-c', str(HOME/'config.yml')])
        if sys.argv[1] == 'worker':
            worker(sys.argv[2],int(sys.argv[3]))
            sys.exit(0)
        host_lock = Path('/root/.xmplus-host.lock').open('a')
        fcntl.flock(host_lock,fcntl.LOCK_EX)
        mode = sys.argv[3]
        manage(sys.argv[1], int(sys.argv[2]), mode, '' if mode in ('remove','import','upgrade') else input().strip())
    except Exception as exc:
        sys.exit('Operation failed: ' + safe_message(exc) + '. Check panel status and journalctl for this node.')
