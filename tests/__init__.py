import os

# A tesztek nem hívhatnak külső szolgáltatást: a Shodan InternetDB-lekérdezés ki van kapcsolva.
os.environ.setdefault("RECON_INTERNETDB", "0")
