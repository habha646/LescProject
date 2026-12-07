"""Compare les appareils vus sur le réseau avec ceux que l'utilisateur connaît."""


def marquer_nouveaux(appareils, macs_connues):
    """Ajoute à chaque appareil la clé "statut" : "connu" ou "nouveau".

    appareils    : liste de dictionnaires {"ip", "mac", "type"}
    macs_connues : ensemble de MAC que l'utilisateur a déjà validées
    """
    connues = {mac.lower() for mac in macs_connues}
    resultat = []
    for appareil in appareils:
        statut = "connu" if appareil["mac"].lower() in connues else "nouveau"
        resultat.append({**appareil, "statut": statut})
    return resultat