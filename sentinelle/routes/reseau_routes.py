"""Page Réseau : liste les appareils vus par ce PC (lecture passive de `arp -a`)."""
from flask import Blueprint, render_template

from ..modules.reseau.appareils import marquer_nouveaux
from ..modules.reseau.arp import lire_table_arp

bp = Blueprint("reseau", __name__, url_prefix="/reseau")


@bp.route("/")
def index():
    # Pas encore de liste d'appareils connus (étape suivante) : tout est "nouveau".
    appareils = marquer_nouveaux(lire_table_arp(), set())
    return render_template("reseau.html", appareils=appareils)