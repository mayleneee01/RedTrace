import csv
import io
import json
import re
from datetime import datetime, timezone

LIMIT = 5 * 1024 * 1024


def flatten(obj, prefix='', depth=0):
    if depth > 16:
        raise ValueError
    for key, value in obj.items():
        path = prefix + key.lower().lstrip('@')
        if isinstance(value, dict):
            yield from flatten(value, path + '.', depth+1)
        elif isinstance(value, list):
            for entry in value:
                if isinstance(entry, dict) and '@Name' in entry:
                    yield str(entry['@Name']).lower(), str(entry.get('#text', ''))
        elif value is not None:
            yield path, str(value).strip()


def normalize(raw):
    if not isinstance(raw, dict) or None in raw:
        raise ValueError
    fields = dict(flatten(raw))
    for key, value in list(fields.items()):
        fields.setdefault(key.split('.')[-1], value)

    def get(names):
        return next((fields[k] for k in names.split() if fields.get(k)), '')

    def pid(names):
        p = get(names)
        return str(int(p, 16)) if re.fullmatch('0x[0-9a-fA-F]+', p) else p

    eid = int(get('eventid eventid.#text event.code event_id id'))
    channel = get('channel provider.name sourcename').lower()
    security = eid >= 4600 or eid == 1102 or 'security' in channel
    if channel and not any(k in channel for k in ('security','sysmon')):
        raise ValueError
    if (not 1 <= eid <= 65535 or ('sysmon' in channel and security)
            or ('security' in channel and eid < 1000)):

        raise ValueError
    dt = datetime.fromisoformat(get('utctime systemtime timecreated timestamp eventtime'))
    if not dt.tzinfo:
        dt = dt.replace(tzinfo=timezone.utc)
    return dict(timestamp=dt.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z'),
                source='Security' if security else 'Sysmon', event=eid,
                host=get('computer computername hostname host.name host'),
                user=get('user subjectusername targetusername user.name accountname'),
                process=get('image sourceimage newprocessname processname process.executable process'),
                command=get('commandline process.command_line command_line command'),
                parent=get('parentimage parentprocessname parent_process parent'),
                pid=pid('newprocessid' if eid == 4688 else 'processid process.pid pid'),
                ppid=pid('processid creatorprocessid ppid' if eid == 4688 else 'parentprocessid ppid'),
                guid=get('processguid sourceprocessguid'), pguid=get('parentprocessguid'),
                src=get('sourceip ipaddress sourceaddress source.ip'), sport=get('sourceport ipport source.port'),
                dst=get('destinationip destaddress destination.ip'), port=get('destinationport destport destination.port'),
                access=get('grantedaccess'), victim=get('targetimage'), share=get('sharename'), file=get('relativetargetname'), service=get('servicefilename'), details=get('details taskcontent'), protocol=get('protocol'), target=get('targetobject'), raw=raw)


def parse(blob, ext):
    if not 0 < len(blob) <= LIMIT:
        raise ValueError
    s = blob.decode('utf-8-sig').strip()
    if '\x00' in s:
        raise ValueError
    if ext == 'csv':
        rows = csv.DictReader(io.StringIO(s), strict=True)
        if (not rows.fieldnames or len(rows.fieldnames)>256
                or len(set(rows.fieldnames)) != len(rows.fieldnames)
                or sum(map(len,rows.fieldnames))>8192):
            raise ValueError
    elif ext == 'json':
        try:
            rows = json.loads(s)
        except json.JSONDecodeError:
            rows = (json.loads(line) for line in s.splitlines() if line.strip())
        if isinstance(rows, dict):
            rows = rows.get('events', [rows])
    else:
        raise ValueError
    out = []
    total = 0
    for row in rows:
        total += len(json.dumps(row, ensure_ascii=False))
        if total > LIMIT*2:
            raise ValueError
        if len(out)>=5000:
            raise ValueError
        out.append(normalize(row))
    if not out:
        raise ValueError
    json.dumps(out, allow_nan=False, ensure_ascii=False).encode()
    return sorted(out, key=lambda e:e['timestamp'])
