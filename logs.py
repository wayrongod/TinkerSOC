"""Normalize OpenSSH records and Wazuh alerts without retaining raw log lines."""
import json
import re
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address

MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
SSH = re.compile(r'\bsshd(?:-session)?(?:\[\d+\])?:\s+(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+) port \d+')
HEADER = re.compile(r'^(?:<\d+>)?(\S+T\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)\s+(\S+)\s+sshd')

def timestamp(value, year, zone):
    if value[:3] in MONTHS:
        month, day, clock = value.split()
        value = f'{year:04}-{MONTHS.index(month)+1:02}-{int(day):02}T{clock}'
    t = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if t.tzinfo is None:
        t = t.replace(tzinfo=zone)
    return t.astimezone(timezone.utc)

def parse_record(record, year, zone):
    if isinstance(record, str):
        line = record
        record = {}
    else:
        record = record.get('_source', record)
        if 'result' in record:
            host, user, ip, result, date = (record[k] for k in ('host','user','ip','result','time'))
            if result not in ('accepted','failed'):
                raise ValueError
            return timestamp(date,year,zone), host, user, ip, result
        line = record.get('full_log') or record.get('MESSAGE','')
    match = SSH.search(line)
    if not match and record.get('SYSLOG_IDENTIFIER') in ('sshd','sshd-session'):
        match = SSH.match('sshd: '+line)
    head = HEADER.match(line)
    host = (record.get('agent') or {}).get('name') or record.get('_HOSTNAME') or (head and head[2])
    if '__REALTIME_TIMESTAMP' in record:
        t = datetime.fromtimestamp(int(record['__REALTIME_TIMESTAMP'])/1e6, timezone.utc)
    else:
        date = record.get('timestamp') or record.get('@timestamp') or (head and head[1])
        if not date:
            return
        t = timestamp(date, year, zone)
    if match:
        result, user, ip = match.groups()
        return t, host, user, ip, result.lower()
    rule = record.get('rule') or {}
    data = record.get('data') or {}
    if 'sshd' in rule.get('groups',[]):
        result = {'5715':'accepted','5716':'failed','5710':'failed'}.get(str(rule.get('id')))
        if result:
            return t,host,data.get('dstuser') or data.get('srcuser'),data.get('srcip'),result

def records(text):
    text = text.lstrip('\ufeff \n\t\r')
    if text.startswith(('[','{')):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            pass  # Wazuh alerts.json and journalctl use one object per line.
        else:
            if isinstance(obj,dict) and 'hits' in obj:
                obj = obj['hits']['hits']
            yield from obj if isinstance(obj,list) else [obj]
            return
    for line in text.splitlines():
        if line.strip():
            yield line.strip()

def parse(text, year, offset):
    zone = timezone(timedelta(minutes=offset))
    rows, skipped = [], 0
    for item in records(text):
        try:
            if isinstance(item,str) and item.startswith('{'):
                item = json.loads(item)
            t, host, user, ip, result = parse_record(item,year,zone)
            if not all(isinstance(s,str) and 0 < len(s.strip()) <= 128 and len(s)<=128
                       for s in (host,user,ip)):
                raise ValueError
            rows.append((t,host,user,str(ip_address(ip)),result))
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,OSError):
            skipped += 1
        if len(rows)>20000:
            raise ValueError('Больше 20 000 событий. Раздели журнал на части.')
    if not rows:
        raise ValueError(f'Нет подходящих событий SSH. Пропущено записей: {skipped}.')
    rows.sort(key=lambda r:r[0])
    return [(t.strftime('%Y-%m-%dT%H:%M:%SZ'),h,u,i,r) for t,h,u,i,r in rows], skipped
