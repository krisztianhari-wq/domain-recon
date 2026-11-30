import os

# A tesztek nem hívhatnak külső szolgáltatást: a Shodan InternetDB-lekérdezés ki van kapcsolva.
os.environ.setdefault("RECON_INTERNETDB", "0")
os.environ.setdefault("RECON_GITHUB_USE_GH", "0")   # a tesztek ne olvassák a gh CLI tokenjét
os.environ.setdefault("RECON_AI_CVE_SWEEP", "0")    # az AI Recon záró CVE-söprése valódi kéréseket küldene
