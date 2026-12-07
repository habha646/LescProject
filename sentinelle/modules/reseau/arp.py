"""Lecture de la table ARP de Windows (`arp -a`).

parse_arp_output : lit du texte, ne lance aucune commande.
lire_table_arp   : lance `arp -a` puis passe le texte à parse_arp_output.
"""

import ipaddress
import re
import subprocess

MAC_BROADCAST = "ff-ff-ff-ff-ff-ff"
MAC_VALIDE = re.compile(r"^([0-9a-f]{2}-){5}[0-9a-f]{2}$")


def parse_arp_output(texte):
    appareils = []
    for ligne in texte.splitlines():
        morceaux = ligne.split()
        if len(morceaux) != 3:
            continue
        ip, mac, type_ = morceaux
        mac = mac.lower()
        try:
            adresse = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not MAC_VALIDE.match(mac):
            continue
        if adresse.is_multicast or mac == MAC_BROADCAST:
            continue
        appareils.append({"ip": ip, "mac": mac, "type": type_.lower()})
    return appareils


def lire_table_arp():
    """Lance `arp -a` et renvoie la liste des appareils. Renvoie [] si la commande échoue."""
    try:
        resultat = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if resultat.returncode != 0:
        return []
    return parse_arp_output(resultat.stdout)