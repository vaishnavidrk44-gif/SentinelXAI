import re
from urllib.parse import urlparse
URL_RE=re.compile(r'(?i)\b(?:https?://|www\.)[^\s<>"\']+')
IP_RE=re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
EMAIL_RE=re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
SHORT={"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","shorturl.at"}
TLDS={".zip",".mov",".click",".top",".xyz",".work",".country",".gq",".tk"}
WORDS={"login","verify","secure","update","account","password","wallet","payment","banking","signin"}
def clean(u):
 u=u.rstrip(".,);]}!?")
 return "http://"+u if u.lower().startswith("www.") else u
def analyze_input(content,input_type):
 text=content.strip(); findings=[]; urls=[clean(u) for u in URL_RE.findall(text)]
 for u in urls:
  try:
   p=urlparse(u); host=(p.hostname or "").lower()
   if not host: continue
   if re.fullmatch(IP_RE,host): findings.append(("URL uses raw IP address",f"{host} is used instead of a domain.",22))
   if host in SHORT: findings.append(("URL shortener detected",f"{host} hides the destination.",12))
   if host.startswith("xn--") or ".xn--" in host: findings.append(("Punycode domain","Look-alike internationalized domains deserve scrutiny.",15))
   if host.count(".")>=3: findings.append(("Deep subdomain",f"{host} contains multiple subdomain levels.",8))
   if any(host.endswith(t) for t in TLDS): findings.append(("Uncommon high-abuse TLD","Domain ending deserves extra scrutiny.",10))
   if p.scheme=="http": findings.append(("Unencrypted HTTP","The URL does not use HTTPS; this alone does not prove maliciousness.",5))
   hits=sorted(w for w in WORDS if w in (p.path+" "+p.query).lower())
   if len(hits)>=2: findings.append(("Account-themed URL path",", ".join(hits),8))
  except Exception: pass
 low=text.lower()
 if input_type!="Suspicious URL":
  rules=[
   (["urgent","immediately","within 24 hours","act now","final warning"],"Urgency pressure","Pressures the recipient to act quickly.",12),
   (["verify your account","confirm your identity","account suspended","account blocked"],"Account verification pressure","Claims an account problem and requests action.",15),
   (["password","otp","one-time password","pin number","cvv"],"Credential reference","Refers to authentication or payment secrets.",18),
   (["gift card","wire transfer","crypto payment","pay now","processing fee"],"Unusual payment request","Requests a potentially risky payment method.",18),
   (["won a prize","you have won","lottery","claim your reward"],"Unexpected reward claim","Unexpected reward language can be a social-engineering lure.",12),
   (["click here","open the link","tap this link"],"Call to click","Directs the recipient to follow a link.",6),
   (["remote access","install this app","screen sharing"],"Remote access request","Asks for remote access or screen sharing.",16)]
  for phrases,title,detail,points in rules:
   hits=[p for p in phrases if p in low]
   if hits: findings.append((title,detail+" Matched: "+", ".join(hits[:3])+".",points))
  if urls: findings.append(("Link included in message",f"Found {len(urls)} URL(s); treat unexpected links cautiously.",8))
 total=min(100,sum(f[2] for f in findings)); level="HIGH" if total>=50 else "MEDIUM" if total>=25 else "LOW"
 rec={"HIGH":["Do not click, reply, pay or download attachments.","Verify the sender through a trusted channel.","Report the message to your provider or security team.","If credentials were entered, change them using the official site and enable MFA."],
 "MEDIUM":["Pause and independently verify the request.","Inspect the domain carefully; do not trust display text alone.","Never share OTPs, passwords, PINs or payment details."],
 "LOW":["No configured high-risk pattern was detected; this does not prove safety.","Verify unexpected requests through an official app or known number.","Keep software and account protections up to date."]}[level]
 return {"score":total,"risk_level":level,"findings":[{"title":a,"detail":b,"points":c} for a,b,c in findings],"indicators":urls,"recommendations":rec,"summary":f"{len(findings)} warning indicator(s) matched."}
def extract_indicators(text):
 urls=sorted(set(clean(u) for u in URL_RE.findall(text)))
 ips=[]
 for ip in set(IP_RE.findall(text)):
  try:
   if all(0<=int(n)<=255 for n in ip.split(".")): ips.append(ip)
  except ValueError: pass
 return {"urls":urls,"ipv4_addresses":sorted(ips),"email_addresses":sorted(set(EMAIL_RE.findall(text)))}
