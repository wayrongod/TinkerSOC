import os
import json
import sqlite3
import http.client
import re
from contextlib import closing
from datetime import datetime
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import wazuh
from logs import parse

ROOT = Path(__file__).resolve().parent
DB = Path(os.getenv('TINKER_DB', ROOT / 'tinker.sqlite3'))
HOST = '127.0.0.1'
PORT = int(os.getenv('TINKER_PORT','8765'))

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db

def init():
    with closing(connect()) as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS imports(
          id INTEGER PRIMARY KEY, label TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP,
          count INTEGER, skipped INTEGER);
        CREATE TABLE IF NOT EXISTS events(
          batch INTEGER REFERENCES imports(id) ON DELETE CASCADE,
          time TEXT, host TEXT, user TEXT, ip TEXT, result TEXT);
        CREATE INDEX IF NOT EXISTS by_batch ON events(batch);
        ''')

def save(label, rows, skipped):
    with closing(connect()) as db, db:
        ident = db.execute('INSERT INTO imports(label,count,skipped) VALUES(?,?,?)',
                           (label,len(rows),skipped)).lastrowid
        db.executemany('INSERT INTO events VALUES(?,?,?,?,?,?)', ((ident,*r) for r in rows))
    return ident

def history():
    with closing(connect()) as db:
        return [dict(row) for row in db.execute('SELECT * FROM imports ORDER BY id DESC')]

def load(ident):
    with closing(connect()) as db:
        return [dict(row) for row in db.execute(
            'SELECT time,host,user,ip,result FROM events WHERE batch=? ORDER BY rowid',(ident,))]

class Handler(BaseHTTPRequestHandler):
    def reply(self, data, status=200, mime='application/json'):
        if not isinstance(data,bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type',mime+'; charset=utf-8')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Cross-Origin-Resource-Policy','same-origin')
        self.end_headers()
        self.wfile.write(data)

    def allowed(self):
        host = f'{HOST}:{self.server.server_port}'
        return (self.headers.get('Host')==host and
                self.headers.get('Origin','http://'+host)=='http://'+host and
                self.headers.get('Sec-Fetch-Site','none') in ('none','same-origin'))

    def do_GET(self):
        if not self.allowed():
            return self.reply({},403)
        if self.path in ('/','/index.html','/correlate.js','/app.js','/style.css'):
            name = self.path[1:] or 'index.html'
            mime = {'.html':'text/html','.js':'text/javascript','.css':'text/css'}[Path(name).suffix]
            return self.reply((ROOT/name).read_bytes(),mime=mime)
        if self.path=='/api/history':
            return self.reply(dict(items=history(),wazuh=wazuh.configured()))
        if re.fullmatch(r'/api/events/\d{1,12}',self.path):
            return self.reply(load(int(self.path.split('/')[-1])))
        self.reply({},404)

    def do_POST(self):
        if not self.allowed() or self.headers.get('X-Tinker')!='1':
            return self.reply({},403)
        try:
            size = int(self.headers.get('Content-Length','0'))
            if not 0<=size<=16000000:
                raise ValueError('Ограничение запроса 16 МБ')
            data = json.loads(self.rfile.read(size))
            if not isinstance(data,dict):
                raise ValueError('Ожидаю объект JSON')
            if self.path=='/api/wazuh':
                label, text = 'Wazuh · 24 ч', wazuh.fetch()
            elif self.path=='/api/import':
                label, text = str(data['name'])[:128],data['text']
                if not isinstance(text,str):
                    raise ValueError('Ожидаю текстовый журнал')
            else:
                return self.reply({},404)
            rows, skipped = parse(text,int(data.get('year',datetime.now().year)),int(data.get('offset',0)))
            self.reply({'id':save(label,rows,skipped)})
        except (OSError,http.client.HTTPException):
            self.reply({'error':'Нет связи с Indexer. Проверь адрес, сеть и сертификат CA.'},502)
        except (TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            self.reply({'error':'Не удалось разобрать структуру данных.'},400)
        except ValueError as exc:
            self.reply({'error':str(exc)},400)
        except sqlite3.Error:
            self.reply({'error':'Ошибка SQLite. Проверь права и свободное место.'},500)

if __name__=='__main__':
    os.umask(0o077)
    init()
    with ThreadingHTTPServer((HOST,PORT), Handler) as server:
        print(f'TinkerSOC   http://{HOST}:{PORT}/',flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
