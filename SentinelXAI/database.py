import sqlite3,json
from datetime import datetime
DB="sentinelx.db"
def connect(): return sqlite3.connect(DB)
def init_db():
 with connect() as c:
  c.execute("""CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT,input_type TEXT,content_preview TEXT,risk_level TEXT,score INTEGER,summary TEXT,findings_json TEXT)""")
def save_scan(kind,text,result):
 with connect() as c:
  c.execute("INSERT INTO scans(created_at,input_type,content_preview,risk_level,score,summary,findings_json) VALUES(?,?,?,?,?,?,?)",
   (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),kind,text[:180].replace("\\n"," "),result["risk_level"],result["score"],result["summary"],json.dumps(result["findings"])))
def get_scans(limit=500):
 with connect() as c: rows=c.execute("SELECT id,created_at,input_type,risk_level,score,summary,content_preview,findings_json FROM scans ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
 keys=["id","created_at","input_type","risk_level","score","summary","content_preview","findings"]
 out=[]
 for row in rows:
  d=dict(zip(keys,row)); d["findings"]=json.loads(d["findings"]); out.append(d)
 return out
def get_stats():
 with connect() as c: rows=c.execute("SELECT risk_level,COUNT(*) FROM scans GROUP BY risk_level").fetchall()
 d=dict(rows); return {"total":sum(d.values()),"high":d.get("HIGH",0),"medium":d.get("MEDIUM",0),"low":d.get("LOW",0)}
