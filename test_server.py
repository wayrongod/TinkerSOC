import json
import os
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
import server, wazuh
from logs import parse

linux = (server.ROOT/'examples/auth.log.txt').read_text()
alerts = (server.ROOT/'examples/alerts.ndjson').read_text()

class LogTests(unittest.TestCase):
    def test_formats(self):
        rows, skipped = parse(linux,2026,180)
        self.assertEqual(len(rows),6)
        self.assertEqual(skipped,0)
        self.assertEqual(rows[0][0],'2026-02-16T14:20:00Z')
        self.assertEqual(rows[-1][-1],'accepted')
        self.assertEqual(parse(alerts,2023,0),(rows,0))

    def test_iso(self):
        msg='2026-03-05T00:01:02.321+01:00 host sshd-session[21]: Failed password for invalid user bob from 2001:db8::1 port 21 ssh2'
        rows,n=parse(msg+'\nnoise',2020,0)
        self.assertEqual(n,1)
        self.assertEqual(rows[0],('2026-03-04T23:01:02Z','host','bob','2001:db8::1','failed'))

    def test_journal(self):
        record={'__REALTIME_TIMESTAMP':'1700000000000000','SYSLOG_IDENTIFIER':'sshd',
                '_HOSTNAME':'lab','MESSAGE':'Accepted publickey for alex from 192.0.2.5 port 555 ssh2'}
        self.assertEqual(parse(json.dumps(record),2026,60)[0][0][0],'2023-11-14T22:13:20Z')

    def test_structured(self):
        record={'timestamp':'2026-01-01T10:00:00Z','rule':{'groups':['sshd'],'id':'5715'},
                'agent':{'name':'app'},'data':{'dstuser':'alice','srcip':'192.0.2.10'}}
        self.assertEqual(parse(json.dumps(record),2026,0)[0][0][-1],'accepted')

    def test_no_data(self):
        with self.assertRaises(ValueError):
            parse('unrelated log',2026,0)

    def test_sqlite(self):
        with TemporaryDirectory() as folder, patch.object(server,'DB',Path(folder)/'test.db'):
            server.init()
            rows,n=parse(linux,2026,180)
            key=server.save('linux',rows,n)
            server.save('wazuh',rows,n)
            server.init()
            self.assertEqual(len(server.history()),2)
            events=server.load(key)
            self.assertEqual(parse(json.dumps(events),2026,0),(rows,0))

    @patch.dict(os.environ, WAZUH_URL='https://example.invalid:9200', WAZUH_USER='demo', WAZUH_PASSWORD='demo', WAZUH_CA='')
    @patch('wazuh.HTTPSConnection')
    def test_indexer(self, client):
        response=client.return_value.getresponse.return_value
        response.status=200
        hits=[{'_source':json.loads(s)} for s in alerts.splitlines()]
        response.read.return_value=json.dumps({'hits':{'hits':hits[::-1]}}).encode()
        self.assertEqual(parse(wazuh.fetch(),2026,0),parse(linux,2026,180))
        self.assertEqual(client.return_value.request.call_args.args[1],'/wazuh-alerts-*/_search')
        response.status=403
        with self.assertRaisesRegex(ValueError,'403'):
            wazuh.fetch()

    @patch.dict(os.environ,WAZUH_URL='http://example.invalid',WAZUH_USER='test',WAZUH_PASSWORD='test')
    def test_require_tls(self):
        with self.assertRaises(ValueError):
            wazuh.fetch()
