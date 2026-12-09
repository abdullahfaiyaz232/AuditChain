import sqlite3, hashlib, json, os
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
ROOT=Path(__file__).resolve().parent
DB=ROOT/'audit.db'; GENESIS='0'*64

def connect():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def digest(seq,actor,action,details,stamp,prev):
    return hashlib.sha256(json.dumps([seq,actor,action,details,stamp,prev],ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

def append(c,actor,action,details):
    last=c.execute('SELECT id,hash FROM audit_logs ORDER BY id DESC LIMIT 1').fetchone(); seq=last['id']+1 if last else 1; prev=last['hash'] if last else GENESIS
    stamp=datetime.now(timezone.utc).isoformat(); h=digest(seq,actor,action,details,stamp,prev)
    c.execute('INSERT INTO audit_logs VALUES(?,?,?,?,?,?,?)',(seq,actor,action,details,stamp,prev,h))
    c.execute('UPDATE chain_state SET log_count=?,head_hash=? WHERE id=1',(seq,h))

def init():
    with connect() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,email TEXT NOT NULL UNIQUE,department TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL,created_at TEXT NOT NULL,prev_hash TEXT NOT NULL,hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS chain_state(id INTEGER PRIMARY KEY CHECK(id=1),log_count INTEGER NOT NULL,head_hash TEXT NOT NULL);
INSERT OR IGNORE INTO chain_state VALUES(1,0,'0000000000000000000000000000000000000000000000000000000000000000');
CREATE VIEW IF NOT EXISTS action_summary AS SELECT action,COUNT(*) AS total FROM audit_logs GROUP BY action;''')
        c.execute('BEGIN IMMEDIATE') if not c.in_transaction else None
        if not c.execute('SELECT COUNT(*) FROM audit_logs').fetchone()[0]:
            c.execute('INSERT OR IGNORE INTO records(name,email,department) VALUES(?,?,?)',('Demo Student','demo@example.com','CSE')); append(c,'System','INIT','Database initialized with demo record')

def verify(c):
    rows=c.execute('SELECT * FROM audit_logs ORDER BY id').fetchall(); prev=GENESIS; bad=[]
    for i,r in enumerate(rows,1):
        if r['id']!=i or r['prev_hash']!=prev or r['hash']!=digest(r['id'],r['actor'],r['action'],r['details'],r['created_at'],r['prev_hash']): bad.append(r['id'])
        prev=r['hash']
    state=c.execute('SELECT * FROM chain_state WHERE id=1').fetchone(); checkpoint=state['log_count']==len(rows) and state['head_hash']==prev
    return {'valid':not bad and checkpoint,'invalid_ids':bad,'count':len(rows),'checkpoint_matches':checkpoint}

class Handler(BaseHTTPRequestHandler):
    def send(self,data,status=200):
        b=json.dumps(data,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path=='/':
            b=(ROOT/'index.html').read_bytes(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.end_headers(); self.wfile.write(b); return
        try:
            with connect() as c:
                c.execute('BEGIN')
                if self.path=='/api/dashboard': self.send({'records':[dict(r) for r in c.execute('SELECT * FROM records ORDER BY id DESC')],'logs':[dict(r) for r in c.execute('SELECT * FROM audit_logs ORDER BY id DESC')],'verification':verify(c),'summary':[dict(r) for r in c.execute('SELECT * FROM action_summary')]})
                elif self.path=='/api/verify': self.send(verify(c))
                else: self.send({'error':'Not found'},404)
        except Exception as e: self.send({'error':str(e)},500)
    def do_POST(self): self.mutate()
    def do_PUT(self): self.mutate()
    def do_DELETE(self): self.mutate()
    def mutate(self):
        try:
            n=int(self.headers.get('Content-Length',0)); assert n<=20000,'Request too large'; d=json.loads(self.rfile.read(n) or b'{}'); actor=str(d.get('actor','Demo Admin')).strip()[:80] or 'Demo Admin'
            with connect() as c:
                c.execute('BEGIN IMMEDIATE'); path=self.path
                if path=='/api/demo/tamper' and self.command=='POST':
                    r=c.execute('SELECT id FROM audit_logs ORDER BY id LIMIT 1').fetchone(); c.execute("UPDATE audit_logs SET details=details||' [UNAUTHORIZED CHANGE]' WHERE id=?",(r['id'],))
                elif path=='/api/demo/reset' and self.command=='POST':
                    c.execute('DELETE FROM audit_logs'); c.execute('DELETE FROM records'); c.execute('INSERT INTO records(name,email,department) VALUES(?,?,?)',('Demo Student','demo@example.com','CSE')); append(c,'System','INIT','Demo database reset')
                elif path=='/api/records' and self.command=='POST':
                    if not verify(c)['valid']: raise ValueError('Chain compromised; reset demo before writing')
                    vals=[str(d.get(k,'')).strip() for k in ('name','email','department')]; assert all(vals) and '@' in vals[1] and all(len(v)<=200 for v in vals),'Enter valid name, email and department'; cur=c.execute('INSERT INTO records(name,email,department) VALUES(?,?,?)',vals); append(c,actor,'INSERT',json.dumps({'id':cur.lastrowid,'name':vals[0],'email':vals[1],'department':vals[2]}))
                elif path.startswith('/api/records/') and self.command in ('PUT','DELETE'):
                    if not verify(c)['valid']: raise ValueError('Chain compromised; reset demo before writing')
                    id=int(path.split('/')[-1]); old=c.execute('SELECT * FROM records WHERE id=?',(id,)).fetchone(); assert old,'Record not found'
                    if self.command=='DELETE': c.execute('DELETE FROM records WHERE id=?',(id,)); append(c,actor,'DELETE',json.dumps(dict(old)))
                    else:
                        vals=[str(d.get(k,'')).strip() for k in ('name','email','department')]; assert all(vals) and '@' in vals[1] and all(len(v)<=200 for v in vals),'Invalid fields'; c.execute('UPDATE records SET name=?,email=?,department=? WHERE id=?',(*vals,id)); append(c,actor,'UPDATE',json.dumps({'before':dict(old),'after':dict(zip(('name','email','department'),vals))}))
                else: raise ValueError('Unknown endpoint')
            self.send({'success':True})
        except (ValueError,AssertionError,sqlite3.IntegrityError) as e: self.send({'error':str(e)},400)
        except Exception as e: self.send({'error':str(e)},500)
if __name__=='__main__':
    init(); print('AuditChain running at http://127.0.0.1:8000',flush=True); ThreadingHTTPServer(('127.0.0.1',8000),Handler).serve_forever()
