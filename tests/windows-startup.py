"""Run only the packaged Windows startup check, with no adapter or network traffic."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = (ROOT / 'windows/internal/wnet/wintun.sha256').read_text().strip()


def check(exe, expected=0):
    result = subprocess.run([str(exe), '--check-wintun'], cwd=exe.parent, timeout=30)
    if result.returncode != expected:
        raise RuntimeError(f'Wintun startup returned {result.returncode}, expected {expected}')


def main():
    archive, = (ROOT / 'dist').glob('fnport-windows-v*.zip')
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        exe = dest / 'fnport.exe'
        dll = dest / 'wintun.dll'
        with zipfile.ZipFile(archive) as z:
            if 'fnport/wintun.dll' in z.namelist() or 'fnport/sing-box.exe' not in z.namelist():
                raise RuntimeError('Unexpected Windows package layout')
            exe.write_bytes(z.read('fnport/fnport.exe'))
        check(exe)
        if hashlib.sha256(dll.read_bytes()).hexdigest() != EXPECTED:
            raise RuntimeError('Extracted DLL differs from the pinned file')
        print('Standalone EXE extracted and loaded the expected Wintun DLL')
        dll.chmod(0o444)
        try:
            check(exe)
        finally:
            dll.chmod(0o666)
        print('Existing read-only DLL loaded successfully')
        for data in (b'', b'invalid test file'):
            dll.write_bytes(data)
            check(exe, 1)
            if dll.read_bytes() != data:
                raise RuntimeError('Existing DLL was overwritten')
        print('Empty and invalid DLLs were rejected and preserved')


if __name__ == '__main__':
    main()
