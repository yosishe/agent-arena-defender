"""Reads the team's values from starter_kit/.env in whatever layout it was pasted. Never prints them."""
import os,re,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).parent/"starter-kit"))
t=(pathlib.Path(__file__).parent/"starter-kit/starter_kit/.env").read_text(encoding="utf-8-sig")
g=lambda *ps: next((m[1].strip("\"'") for p in ps for m in [re.search(p,t,re.M)] if m),"")
API=g(r"^RANGE_API=(\S+)",r"--api\s+(\S+)"); TOKEN=g(r"^TOKEN=(\S+)",r"--token\s+(\S+)")
os.environ.update(RANGE_API=API,TOKEN=TOKEN,ANTHROPIC_BASE_URL=g(r"^ANTHROPIC_BASE_URL=(\S+)").rstrip("/"),ANTHROPIC_API_KEY=g(r"ANTHROPIC_API_KEY=(\S+)"))
