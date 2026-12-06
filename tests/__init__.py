import os

# A tesztek nem hívhatnak külső szolgáltatást: a Shodan InternetDB-lekérdezés ki van kapcsolva.
os.environ.setdefault("RECON_INTERNETDB", "0")
os.environ.setdefault("RECON_GITHUB_USE_GH", "0")   # a tesztek ne olvassák a gh CLI tokenjét
os.environ.setdefault("RECON_AI_BASELINE", "0")     # az AI Recon alapköre valódi kéréseket küldene (külön tesztek kapcsolják be)
os.environ.setdefault("RECON_AI_CVE_SWEEP", "0")    # az AI Recon záró CVE-söprése valódi kéréseket küldene
os.environ["RECON_BRANDEFENSE_TOKEN_FILE"] = ""       # a tesztek ne kérdezzék le a Brandefense-t (álkliens van)
os.environ.setdefault("RECON_DOMAINMETA_NET", "0")   # security.txt / RDAP / SaaS GET-ek kikapcsolva (a tesztek saját álkliensűek)
os.environ.setdefault("RECON_AI_SWEEP", "0")      # az AI Recon lefedettségi söprése valódi eszközöket hívna (külön tesztek kapcsolják be)
os.environ.setdefault("RECON_AI_STALL", "0")      # a haszon-alapú leállás kikapcsolva (külön tesztek kapcsolják be)
