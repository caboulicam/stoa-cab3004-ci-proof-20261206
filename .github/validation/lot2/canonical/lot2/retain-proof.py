"""Keep the identities and results of the two owned Compose projects."""

from pathlib import Path
import re
import shutil
import sys

arch = sys.argv[1]
assert arch in ('amd64', 'arm64')
base = Path('lot2')
evidence = Path('evidence')
for replay in base.glob(f'replay-{arch}.*'):
    for name in ('a-start.txt', 'b-start.txt'):
        source = replay / name
        if source.is_file():
            shutil.copyfile(source, evidence / name)
source = base / f'cold-pull-{arch}.json'
if source.is_file():
    shutil.copyfile(source, evidence / source.name)
credentials = set()
for env_file in base.glob(f'replay-{arch}.*/[ab]/deploy/docker-compose/.env'):
    for line in env_file.read_bytes().splitlines():
        name, _, value = line.partition(b'=')
        if name.endswith((b'_KEY',b'_PASSWORD',b'_SECRET',b'_TOKEN')) and len(value)>=16:
            credentials.add(value.strip(b"'\""))
for file in evidence.glob('*.txt'):
    data = file.read_bytes()
    for value in credentials:
        data = data.replace(value, b'[REDACTED]')
    data = re.sub(rb'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', b'[REDACTED]', data)
    data = re.sub(rb'(?i)(mcp-session-id[=:][ \t]*)[a-f0-9-]{25,}', rb'\1[REDACTED]', data)
    if re.search(rb'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/]{20,}',data):
        file.write_text('Omitted because of a private-key pattern.\n')
        raise SystemExit(1)
    file.write_bytes(data)
