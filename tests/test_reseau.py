import subprocess
from unittest.mock import patch

from sentinelle.modules.reseau.appareils import marquer_nouveaux
from sentinelle.modules.reseau.arp import lire_table_arp, parse_arp_output

# Faux résultat de "arp -a" : adresses inventées (le dépôt est public)
TEXTE_ARP = """
Interface: 10.0.0.7 --- 0xe
  Internet Address      Physical Address      Type
  10.0.0.1              aa-bb-cc-dd-ee-01     dynamic
  10.0.0.2              aa-bb-cc-dd-ee-02     dynamic
  10.0.63.255           ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
"""

PC = {"ip": "10.0.0.1", "mac": "aa-bb-cc-dd-ee-01", "type": "dynamic"}
INCONNU = {"ip": "10.0.0.9", "mac": "aa-bb-cc-dd-ee-09", "type": "dynamic"}


# --- parse_arp_output ---

def test_garde_seulement_les_vrais_appareils():
    appareils = parse_arp_output(TEXTE_ARP)
    assert len(appareils) == 2


def test_format_d_un_appareil():
    premier = parse_arp_output(TEXTE_ARP)[0]
    assert premier == {"ip": "10.0.0.1", "mac": "aa-bb-cc-dd-ee-01", "type": "dynamic"}


def test_texte_vide():
    assert parse_arp_output("") == []


def test_ligne_bizarre():
    assert parse_arp_output("n'importe quoi\n a b c \n") == []


# --- entrées suspectes ---

def test_ip_impossible_est_ignoree():
    assert parse_arp_output("  999.1.1.1   aa-bb-cc-dd-ee-01   dynamic") == []


def test_mac_trop_courte_est_ignoree():
    assert parse_arp_output("  10.0.0.1   aa-bb-cc   dynamic") == []


def test_mac_avec_des_lettres_impossibles_est_ignoree():
    assert parse_arp_output("  10.0.0.1   zz-zz-zz-zz-zz-zz   dynamic") == []


def test_commande_cachee_dans_le_texte_est_ignoree():
    assert parse_arp_output("10.0.0.1; rm -rf /   aa-bb-cc-dd-ee-01   dynamic") == []


def test_mac_en_majuscules_est_acceptee_et_normalisee():
    resultat = parse_arp_output("  10.0.0.1   AA-BB-CC-DD-EE-01   dynamic")
    assert resultat[0]["mac"] == "aa-bb-cc-dd-ee-01"


# --- lire_table_arp ---

def test_lire_table_arp_si_la_commande_n_existe_pas():
    with patch("sentinelle.modules.reseau.arp.subprocess.run", side_effect=FileNotFoundError):
        assert lire_table_arp() == []


def test_lire_table_arp_si_la_commande_est_trop_lente():
    with patch(
        "sentinelle.modules.reseau.arp.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="arp", timeout=5),
    ):
        assert lire_table_arp() == []


# --- marquer_nouveaux ---

def test_appareil_connu_est_marque_connu():
    resultat = marquer_nouveaux([PC], {"aa-bb-cc-dd-ee-01"})
    assert resultat[0]["statut"] == "connu"


def test_appareil_inconnu_est_marque_nouveau():
    resultat = marquer_nouveaux([PC, INCONNU], {"aa-bb-cc-dd-ee-01"})
    assert [a["statut"] for a in resultat] == ["connu", "nouveau"]


def test_liste_connue_vide_tout_est_nouveau():
    resultat = marquer_nouveaux([PC, INCONNU], set())
    assert all(a["statut"] == "nouveau" for a in resultat)


def test_majuscules_dans_les_macs_connues():
    resultat = marquer_nouveaux([PC], {"AA-BB-CC-DD-EE-01"})
    assert resultat[0]["statut"] == "connu"


# --- page /reseau/ ---

def test_page_reseau_affiche_les_appareils(client, monkeypatch):
    monkeypatch.setattr("sentinelle.routes.reseau_routes.lire_table_arp", lambda: [PC])
    resp = client.get("/reseau/")
    assert resp.status_code == 200
    assert b"10.0.0.1" in resp.data
    assert "Nouveau, à vérifier".encode() in resp.data


def test_page_reseau_sans_appareil(client, monkeypatch):
    monkeypatch.setattr("sentinelle.routes.reseau_routes.lire_table_arp", lambda: [])
    resp = client.get("/reseau/")
    assert resp.status_code == 200
    assert "Aucun appareil détecté".encode() in resp.data