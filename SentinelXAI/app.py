import streamlit as st
import pandas as pd, json
from detector import analyze_input, extract_indicators
from database import init_db, save_scan, get_scans, get_stats
st.set_page_config(page_title="SentinelX AI",page_icon="🛡️",layout="wide")
init_db()
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700&family=Inter:wght@400;600;800&display=swap');
.stApp{background:radial-gradient(ellipse at 10% 0%,#172c50 0%,#080d19 48%);color:#edf4ff}
[data-testid="stSidebar"]{background:#0b1324;border-right:1px solid #263b5c}
.brand{font-family:Orbitron,sans-serif;letter-spacing:2px;font-size:30px;font-weight:700;color:#fff}
.hero{padding:24px;border:1px solid #29456b;border-radius:18px;background:linear-gradient(115deg,#19365bd9,#161235d9)}
.sub,.muted{color:#9db1ce}
.kpi{background:linear-gradient(145deg,#14213a,#0c1425);border:1px solid #263b5c;padding:17px;border-radius:14px}
.kpi-label{color:#91a2bd;font-size:12px;letter-spacing:1px}.kpi-value{font-size:28px;font-weight:800;color:#f1f7ff}
div.stButton>button{background:linear-gradient(90deg,#087fae,#6550c8);color:white;border:0;border-radius:10px;font-weight:700}
.stTextArea textarea,.stTextInput input{background:#0b1426!important;color:#eff7ff!important;border:1px solid #2b4163!important}
</style>""",unsafe_allow_html=True)
st.sidebar.markdown('<div class="brand" style="font-size:20px">SENTINELX AI</div><div class="sub">THREAT INTELLIGENCE CONSOLE</div>',unsafe_allow_html=True)
page=st.sidebar.radio("NAVIGATION",["Overview","Threat Scanner","Scan History","IOC Extractor","About & Safety"])
stats=get_stats(); scans=get_scans()
if page=="Overview":
 st.markdown('<div class="hero"><div class="brand">SENTINELX AI</div><h2>See the threat before it sees you.</h2><div class="sub">Explainable security triage for suspicious messages, URLs and email content.</div></div>',unsafe_allow_html=True)
 cols=st.columns(4)
 for c,(label,val) in zip(cols,[("TOTAL SCANS",stats["total"]),("HIGH RISK",stats["high"]),("MEDIUM RISK",stats["medium"]),("LOW RISK",stats["low"])]):
  c.markdown(f'<div class="kpi"><div class="kpi-label">{label}</div><div class="kpi-value">{val}</div></div>',unsafe_allow_html=True)
 a,b=st.columns([1.3,1])
 with a:
  st.subheader("Recent security activity")
  if scans: st.dataframe(pd.DataFrame(scans)[["created_at","input_type","risk_level","score","summary"]].head(8),use_container_width=True,hide_index=True)
  else: st.info("No scans yet. Start with Threat Scanner.")
 with b:
  st.subheader("Risk distribution")
  if stats["total"]: st.bar_chart(pd.DataFrame({"Scans":[stats["low"],stats["medium"],stats["high"]]},index=["Low","Medium","High"]),color="#35d9ff")
  else: st.caption("Chart appears after your first scan.")
 st.markdown("---")
 x,y,z=st.columns(3)
 x.markdown("**01 / URL signals**\\n\\nIP hosts, shorteners, deep subdomains, suspicious TLDs and risky paths.")
 y.markdown("**02 / Message signals**\\n\\nUrgency, credential requests, payment pressure and impersonation language.")
 z.markdown("**03 / Explainability**\\n\\nEvery result shows matched indicators and recommended next steps.")
elif page=="Threat Scanner":
 st.markdown('<div class="hero"><div class="brand">THREAT SCANNER</div><div class="sub">Analyze locally. Never paste passwords, OTPs or confidential data.</div></div>',unsafe_allow_html=True)
 typ=st.selectbox("Input type",["Suspicious URL","SMS / Chat Message","Email Content"])
 text=st.text_area("Paste content to analyze",height=180,placeholder="Paste a suspicious URL, message or email...")
 consent=st.checkbox("I confirm this content contains no passwords, OTPs or other secrets.")
 if st.button("⚡ ANALYZE THREAT",use_container_width=True):
  if not text.strip(): st.warning("Enter content first.")
  elif not consent: st.warning("Confirm sensitive information has been removed.")
  else:
   result=analyze_input(text,typ); save_scan(typ,text,result)
   st.session_state["result"]=result
 if "result" in st.session_state:
  r=st.session_state["result"]; color={"HIGH":"#ff5364","MEDIUM":"#ffbd4a","LOW":"#40d9a2"}[r["risk_level"]]
  st.markdown(f'<div class="hero"><div class="kpi-label">RISK CLASSIFICATION</div><div style="font-size:34px;font-weight:800;color:{color}">{r["risk_level"]} RISK</div><div class="sub">Score: {r["score"]}/100 • {r["summary"]}</div></div>',unsafe_allow_html=True)
  a,b=st.columns(2)
  with a:
   st.subheader("Why it was flagged")
   if r["findings"]:
    for f in r["findings"]: st.markdown(f'- **{f["title"]}** — {f["detail"]} `+{f["points"]}`')
   else: st.success("No configured warning indicators matched.")
  with b:
   st.subheader("Recommended response")
   for item in r["recommendations"]: st.markdown("- "+item)
  with st.expander("Technical details"): st.json(r)
  st.caption("Heuristic triage only—not a definitive verdict or proof of safety.")
elif page=="Scan History":
 st.markdown('<div class="hero"><div class="brand">SCAN HISTORY</div><div class="sub">Locally stored scan records.</div></div>',unsafe_allow_html=True)
 if scans:
  df=pd.DataFrame(scans); st.dataframe(df[["id","created_at","input_type","risk_level","score","summary"]],use_container_width=True,hide_index=True)
  st.download_button("Download CSV",df.to_csv(index=False).encode(),"sentinelx_history.csv","text/csv")
 else: st.info("No records yet.")
elif page=="IOC Extractor":
 st.markdown('<div class="hero"><div class="brand">IOC EXTRACTOR</div><div class="sub">Extract URLs, IPv4 addresses and email addresses from incident notes.</div></div>',unsafe_allow_html=True)
 raw=st.text_area("Paste text",height=200)
 if st.button("EXTRACT INDICATORS"):
  result=extract_indicators(raw); st.json(result)
  st.download_button("Download JSON",json.dumps(result,indent=2),"sentinelx_iocs.json","application/json")
else:
 st.markdown('<div class="hero"><div class="brand">ABOUT SENTINELX AI</div><div class="sub">An educational defensive prototype for explainable first-pass threat triage.</div></div>',unsafe_allow_html=True)
 st.code("Streamlit UI → detector.py heuristic engine → explainable findings → SQLite audit history → dashboard / CSV export")
 st.warning("Does not visit URLs, execute files, inspect attachments, query live threat feeds, or use a trained ML model. False positives and false negatives are possible.")
 st.markdown("- A LOW score is not proof of safety.\\n- Never open suspicious links to test them.\\n- Do not upload malware, credentials, OTPs or private company data.\\n- For real incidents, use approved security tools and contact your security team.")
