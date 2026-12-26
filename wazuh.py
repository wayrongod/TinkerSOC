import os
import ssl
import json
import base64
from http.client import HTTPSConnection
from urllib.parse import urlsplit

def configured():
    return all(os.getenv('WAZUH_'+key) for key in ('URL','USER','PASSWORD'))

def fetch():
    if not configured():
        raise ValueError('Заполни WAZUH_URL, WAZUH_USER и WAZUH_PASSWORD перед запуском.')
    url = urlsplit(os.environ['WAZUH_URL'])
    if url.scheme!='https' or not url.hostname or url.username or url.path not in ('','/') or url.query or url.fragment:
        raise ValueError('Ожидаю адрес Indexer в формате https://host:9200')
    context = ssl.create_default_context(cafile=os.getenv('WAZUH_CA') or None)
    conn = HTTPSConnection(url.hostname,url.port or 9200,context=context,timeout=12)
    auth = (os.environ['WAZUH_USER']+':'+os.environ['WAZUH_PASSWORD']).encode()
    query = {'size':2000,'sort':[{'timestamp':'desc'}],
             '_source':['timestamp','agent.name','rule.id','rule.groups','data.srcip',
                        'data.dstuser','data.srcuser','full_log'],
             'query':{'bool':{'filter':[{'range':{'timestamp':{'gte':'now-24h'}}},
                                        {'match':{'rule.groups':'sshd'}}]}}}
    try:
        conn.request('POST','/wazuh-alerts-*/_search',json.dumps(query),{
            'Content-Type':'application/json','Authorization':'Basic '+base64.b64encode(auth).decode()})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f'Wazuh Indexer вернул HTTP {response.status}')
        body = response.read(16000001)
        if len(body)>16000000:
            raise ValueError('Ответ Indexer превышает 16 МБ')
        payload = json.loads(body)
        if payload.get('timed_out') or payload.get('_shards',{}).get('failed'):
            raise ValueError('Indexer вернул неполные данные')
        return json.dumps(payload['hits']['hits'][::-1])
    finally:
        conn.close()
