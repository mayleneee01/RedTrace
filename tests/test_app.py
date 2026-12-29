import pytest
from backend import main
from backend.engine import RULES, ROOT, analyze
from backend.parser import parse, normalize

def test_csv():
    events=analyze(parse((ROOT/'samples/security.csv').read_bytes(),'csv'))['events']
    assert [e['event'] for e in events]==[4688,4688,4698]
    assert events[1]['parentId']==0 and events[1]['pid']=='28'
    assert events[2]['matches'][0]['tech']=='T1053.005'

def test_sample():
    events=analyze(parse((ROOT/'samples/otrf.json').read_bytes(),'json'))['events']
    assert len(events)==13 and events[0]['dst']
    assert events[2]['parentId']==1 and events[1]['matches'][0]['tech']=='T1087.001'

def test_nested():
    e=normalize({'Event':{'System':{'EventID':1,'TimeCreated':{'@SystemTime':'2024-01-01T02:00:00+02:00'}},'EventData':{'Image':'x.exe'}}})
    assert e['timestamp']=='2024-01-01T00:00:00.000000Z' and e['process']=='x.exe'

@pytest.mark.parametrize('data,ext',[(b'{}','json'),(b'[]','json'),(b'no','csv'),(b'\xff','json'),(b'0'*5242881,'json'),(b'{}','exe')])
def test_bad(data,ext):
    with pytest.raises(ValueError):
        parse(data,ext)

def test_database(tmp_path,monkeypatch):
    monkeypatch.setattr(main,'DB',tmp_path/'sample.db')
    assert main.latest() is None
    assert main.latest(main.sample())==main.latest()

def test_rules():
    examples=['pwsh','cmd','wscript','cscript','whoami','hostname','ipconfig','netstat','tasklist','net','net1','reg','sc','','','','']
    assert len(examples)==17
    for i,(image,r) in enumerate(zip(examples,RULES)):
        raw=dict(timestamp='2025-01-01T00:00:00Z',EventID=r.get('event',1),Image=image+'.exe',
                 TargetObject=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Test',
                 ParentImage='file.scr', ServiceFileName=r'C:\Windows\cmd.exe', Details=r'C:\Temp\log', CommandLine={0:' -enc',2:'x.vbs',3:'x.js',9:' user',10:' localgroup',11:' query',12:' query'}.get(i,'').join(['name','']))
        assert r in analyze([normalize(raw)])['events'][0]['matches']


@pytest.mark.parametrize('index,fields,remove', [
    (17,dict(Image='cmd.exe',ParentImage=r'C:\Windows\WmiPrvSE.exe'),'ParentImage'),
    (18,dict(Image='pwsh.exe',ParentImage=r'C:\Office\Excel.exe'),'ParentImage'),
    (19,dict(EventID=10,SourceImage=r'C:\Windows\powershell.exe',TargetImage=r'C:\Windows\lsass.exe',GrantedAccess='0x1010'),'GrantedAccess'),
    (20,dict(EventID=5145,ShareName=r'\\*\ADMIN$',RelativeTargetName='PSEXESVC.exe',IpAddress='192.0.2.10'),'RelativeTargetName'),
    (21,dict(EventID=4697,ServiceFileName=r'C:\Users\Public\demo.exe'),'ServiceFileName'),
    (22,dict(Image='sdelete.exe',ParentImage=r'C:\Windows\cmd.exe'),'ParentImage'),
    (23,dict(Image='psexesvc.exe',ParentImage=r'C:\Windows\services.exe'),'ParentImage')
])
def test_new_rules(index,fields,remove):
    raw={'UtcTime':'2025-01-01T12:00:00Z','EventID':1,**fields}
    def hits():
        return analyze([normalize(raw)])['events'][0]['matches']
    assert RULES[index] in hits()
    raw.pop(remove)
    assert not hits()


def test_day1():
    events=main.sample()['events']
    assert len(events)==271
    assert sum(bool(e['matches']) for e in events)==30
    assert len({m['tactics'][0] for e in events for m in e['matches']})==4
    assert all(e['matches'] or e['unmapped'] for e in events)


@pytest.mark.parametrize('image',['powershell.exe','cmd.exe','WmiPrvSE.exe','pwsh.exe'])
def test_normal(image):
    raw=dict(UtcTime='2025-01-01T00:00:00Z',EventID=1,Image=image)
    assert not analyze([normalize(raw)])['events'][0]['matches']
