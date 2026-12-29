import gzip
import json
import re
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]


def catalog():
    with gzip.open(ROOT/'data/enterprise-attack.json.gz') as f:
        items = json.load(f)['objects']
    return items[0]['x_mitre_version'], {
        x['external_references'][0]['external_id']: (x['name'], re.sub(r'\[([^]]+)\]\([^)]+\)|\(Citation:[^)]+\)', r'\1', x['description'].split('\n')[0])[:550], [p['phase_name'] for p in x['kill_chain_phases']])
        for x in items if x['type']=='attack-pattern' and not x.get('revoked') and not x.get('x_mitre_deprecated')
    }


ADVICE = {
    'T1047':'Check WMI-Activity logs for the caller and child process.',
    'T1059.001':'Compare PowerShell 4104 records and the parent process with approved scripts.',
    'T1003.001':'Compare Sysmon 10 GrantedAccess and CallTrace with approved security tools.',
    'T1021.002':'Correlate the source and logon session with events 4624, 5145 and 4697.',
    'T1543.003':'Verify the service binary signature, path and approved changes.',
    'T1070.004':'Check Sysmon 23 or 26 for deletions with the same GUID.',
    'T1569.002':'Compare service events with 4697 and known administration tools.',
    'T1053.005':'Check the task XML, creator and file path.',
    'T1547.001':'Compare the Run value with approved startup entries.',
    'T1136':'Check the creator and group changes after event 4720.',
}

VERSION, TECH = catalog()
RULES = yaml.safe_load((ROOT/'backend/rules.yaml').read_text())
for i, rule in enumerate(RULES, 1):
    name, description, tactics = TECH[rule['tech']]
    rule.update(id=f'RT-{i:03}', name=name, description=description, tactics=tactics, advice=ADVICE.get(rule["tech"],"Compare arguments, parent and account in Sysmon 1 or 4688 against the host baseline."))


CONDITIONS = ('command','target','parent','process','victim','access','share','file','src','service','details')


def match(e):
    image = re.split(r'[\\/]', e['process'].lower())[-1].removesuffix('.exe')
    for r in RULES:
        if 'event' in r:
            if e['event'] != r['event']:
                continue
        elif e['event'] not in (1,4688) or not re.fullmatch(r['image'], image):
            continue
        if all(re.search(r[k], e[k], re.I) for k in CONDITIONS if k in r):
            yield r


def analyze(events):
    processes = {}
    for i, e in enumerate(events):
        e.update(id=i, matches=list(match(e)))
        if not e['matches']:
            e['unmapped'] = {
                1:'Process context did not match a rule',
                10:'Source, target or access rights did not match',
                5145:'Share indicators did not match',
                3:'A connection alone is insufficient',
                4697:'Service path did not match'
            }.get(e['event'], 'No rule matched')
        host = e['host'].lower()
        def key(g, p):
            return (host, g.lower() if g else 'pid:'+p)
        if not e['process']:
            continue
        if e['event'] not in (1,4688):
            e['node'] = processes.get(key(e['guid'],e['pid']),i) if e['guid'] or e['pid'] else i
            continue
        e['node'] = i
        if host and (e['pguid'] or e['ppid']):
            parent = processes.get(key(e['pguid'],e['ppid']))
            if parent is not None:
                e['parentId'] = parent
        if host and e['guid']:
            processes[key(e['guid'],'')] = i
        if host and e['pid']:
            processes[key('',e['pid'])] = i
    return dict(version=VERSION, events=events)
