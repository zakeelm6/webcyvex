#!/usr/bin/env python3
# desktop.py -- WebCyvex en FENETRE NATIVE (pywebview/WebKitGTK), pas un navigateur.
# Demarre Flask en tache de fond et affiche l'UI dans une fenetre d'application.
import threading, time, urllib.request
import webview
from app import app, HOST, PORT

def serve():
    app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)

def main():
    threading.Thread(target=serve, daemon=True).start()
    url = f"http://{HOST}:{PORT}"
    for _ in range(50):
        try:
            urllib.request.urlopen(url, timeout=1); break
        except Exception:
            time.sleep(0.25)
    webview.create_window("WebCyvex", url, width=1160, height=870, min_size=(900, 640))
    webview.start()   # bloque jusqu'a fermeture de la fenetre, puis le process s'arrete

if __name__ == "__main__":
    main()
