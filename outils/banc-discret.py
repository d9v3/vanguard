#!/usr/bin/env python3
"""Banc du mode discret : ce que coûte une analyse de Vanguard à un « jeu » qui prend tout le processeur.

Usage : outils/banc-discret.py PROGRAMME_AVANT PROGRAMME_APRES [--fichiers N] [--tours N]

Pour chaque programme, autant de fils de calcul que de cœurs (le « jeu », en priorité normale) tournent pendant que
Vanguard analyse un dossier de fichiers inventés (`vanguard antivirus DOSSIER`). Mesuré : le travail du jeu par seconde
(comparé au jeu seul), la durée de l'analyse, le temps processeur de Vanguard (programmes lancés compris), sa mémoire
la plus haute, ses lectures et écritures de disque (blocs de 512 octets vus par le noyau), et la politesse (nice) de
Vanguard relevée pendant l'analyse.

Tout tourne dans un dossier jetable : HOME et les dossiers XDG y pointent, VANGUARD_HORS_LIGNE=1 ; rien n'est lu ni écrit
dans le compte de la personne. Les lectures de disque comptent ce que le cache du noyau n'avait pas déjà : vider ce cache
demande l'administrateur, ce que ce banc ne fait pas (dit dans la sortie).
"""

import argparse
import multiprocessing
import os
import shutil
import sys
import tempfile
import time


def jeu(compte):
    """Un fil du « jeu » : du calcul sans fin, chaque tour compté dans `compte` (arrêté de l'extérieur)."""
    x = 1
    while True:
        for _ in range(10_000):
            x = (x * 1_103_515_245 + 12_345) % 2_147_483_648
        compte.value += 1


def debit_pendant(action):
    """Le jeu sur chaque cœur pendant `action()` ; rend (tours du jeu par seconde, ce que rend l'action)."""
    comptes = [multiprocessing.Value("q", 0, lock=False) for _ in range(os.cpu_count() or 1)]
    procs = [multiprocessing.Process(target=jeu, args=(c,)) for c in comptes]
    for p in procs:
        p.start()
    time.sleep(1)
    depart = sum(c.value for c in comptes)
    debut = time.monotonic()
    rendu = action()
    tours = sum(c.value for c in comptes) - depart
    duree = time.monotonic() - debut
    for p in procs:
        p.terminate()
    for p in procs:
        p.join()
    return tours / duree, rendu


def nice_de(pid):
    """La politesse du processus `pid` (champ 19 de /proc/PID/stat), ou None."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            texte = f.read()
        return int(texte.rsplit(")", 1)[1].split()[16])
    except (OSError, ValueError, IndexError):
        return None


def analyser_mesure(programme, dossier, env):
    """Comme `analyser`, avec l'usage du processeur, de la mémoire et du disque par os.wait4."""
    debut = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.environ.clear()
        os.environ.update(env)
        fd = os.open(os.devnull, os.O_RDWR)
        for i in (0, 1, 2):
            os.dup2(fd, i)
        try:
            os.execv(programme, [programme, "antivirus", str(dossier)])
        finally:
            os._exit(127)
    nices = set()
    while True:
        fini, statut, usage = os.wait4(pid, os.WNOHANG)
        if fini == pid:
            break
        n = nice_de(pid)
        if n is not None:
            nices.add(n)
        time.sleep(0.2)
    return {
        "code": os.waitstatus_to_exitcode(statut),
        "duree": time.monotonic() - debut,
        "processeur": usage.ru_utime + usage.ru_stime,
        "memoire_mio": usage.ru_maxrss / 1024,
        "lus": usage.ru_inblock,
        "ecrits": usage.ru_oublock,
        "nice": sorted(nices),
    }


def preparer(racine, nombre):
    """Un dossier de fichiers inventés : du texte, du binaire pseudo-aléatoire, quelques scripts."""
    dossier = os.path.join(racine, "a-analyser")
    os.makedirs(dossier)
    graine = 12345
    for i in range(nombre):
        sous = os.path.join(dossier, f"d{i % 50:02}")
        os.makedirs(sous, exist_ok=True)
        if i % 3 == 0:
            contenu = (f"# note {i}\n" + "texte inventé pour le banc\n" * (i % 200 + 1)).encode()
            nom = f"note{i}.txt"
        elif i % 3 == 1:
            octets = bytearray()
            for _ in range(4096 + (i % 64) * 1024):
                graine = (graine * 1_103_515_245 + 12_345) % 2_147_483_648
                octets.append(graine >> 16 & 0xFF)
            contenu = bytes(octets)
            nom = f"donnee{i}.bin"
        else:
            contenu = f"#!/bin/sh\necho banc {i}\n".encode()
            nom = f"script{i}.sh"
        with open(os.path.join(sous, nom), "wb") as f:
            f.write(contenu)
    return dossier


def main():
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("avant")
    a.add_argument("apres")
    a.add_argument("--fichiers", type=int, default=3000)
    a.add_argument("--tours", type=int, default=2)
    o = a.parse_args()
    for p in (o.avant, o.apres):
        if not os.access(p, os.X_OK):
            sys.exit(f"programme introuvable : {p}")

    racine = tempfile.mkdtemp(prefix="banc-discret-")
    try:
        dossier = preparer(racine, o.fichiers)
        maison = os.path.join(racine, "maison")
        os.makedirs(maison)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": maison,
            "XDG_CONFIG_HOME": os.path.join(maison, ".config"),
            "XDG_DATA_HOME": os.path.join(maison, ".local/share"),
            "XDG_CACHE_HOME": os.path.join(maison, ".cache"),
            "XDG_STATE_HOME": os.path.join(maison, ".local/state"),
            "VANGUARD_HORS_LIGNE": "1",
            "VANGUARD_LANG": "fr",
            "LANG": "fr_CA.UTF-8",
        }
        # Une analyse à blanc par programme : le cache du noyau tient alors les fichiers et la base ClamAV pour
        # chacun, et les deux partent du même point.
        for p in (o.avant, o.apres):
            analyser_mesure(p, dossier, env)

        seul, _ = debit_pendant(lambda: time.sleep(20))
        print(f"Jeu seul : {seul:,.0f} tours/s ({os.cpu_count()} fils)".replace(",", " "))

        for nom, p in (("avant", o.avant), ("après", o.apres)):
            for t in range(o.tours):
                debit, m = debit_pendant(lambda p=p: analyser_mesure(p, dossier, env))
                print(
                    f"{nom} #{t + 1} : analyse {m['duree']:.1f} s (code {m['code']}), Vanguard {m['processeur']:.1f} s"
                    f" de processeur, {m['memoire_mio']:.0f} Mio au plus, {m['lus']} blocs lus, {m['ecrits']} écrits,"
                    f" nice {m['nice']} ; jeu {debit / seul * 100:.1f} % de son débit seul"
                )
        print(
            "Non mesuré : le disque à froid (vider le cache du noyau demande l'administrateur) ; la classe « au repos »"
            " du disque n'agit que sous bfq ou mq-deadline (kyber et none l'ignorent)."
        )
        for disque in sorted(os.listdir("/sys/block")):
            chemin = "/sys/block/" + disque + "/queue/scheduler"
            if os.path.isfile(chemin):
                with open(chemin, encoding="utf-8") as f:
                    print(f"Ordonnanceur de {disque} : {f.read().strip()}")
    finally:
        shutil.rmtree(racine, ignore_errors=True)


if __name__ == "__main__":
    main()
