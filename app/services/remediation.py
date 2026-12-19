"""Catalogue contrôlé de remédiations. DIGITALIS n'exécute rien : les commandes sont affichées à copier.

Niveaux (section 28 du dossier) : info / low / medium. Le niveau « high » est exclu du MVP.
"""
from __future__ import annotations

CATALOG: dict[str, dict] = {
    "LNX-FREE-MEM": dict(title="Vérifier la mémoire libre", os="linux", risk="low", admin=False,
                         steps=["Afficher l'état de la mémoire et du swap."], command="free -h", rollback="Aucune modification."),
    "LNX-DF": dict(title="Vérifier l'espace disque", os="linux", risk="low", admin=False,
                   steps=["Afficher l'occupation des partitions."], command="df -h", rollback="Aucune modification."),
    "LNX-MOUNT-STATE": dict(title="Lister les systèmes de fichiers en lecture seule", os="linux", risk="low", admin=False,
                            steps=["Repérer les montages en 'ro'."], command="findmnt -O ro", rollback="Aucune modification."),
    "LNX-SVC-STATUS": dict(title="Afficher le statut d'un service", os="linux", risk="low", admin=False,
                           steps=["Remplacer <service> par l'unité concernée."], command="systemctl status <service> --no-pager",
                           rollback="Aucune modification."),
    "LNX-SVC-RESTART": dict(title="Redémarrer un service", os="linux", risk="medium", admin=True,
                            steps=["Vérifier les preuves et les dépendances.", "Prévenir les utilisateurs si le service est en production.",
                                   "Exécuter la commande manuellement puis ré-importer les journaux."],
                            command="sudo systemctl restart <service>",
                            rollback="Si le service ne redémarre pas : journalctl -u <service> -n 100 puis restaurer la configuration précédente."),
    "LNX-DNS-STATUS": dict(title="Vérifier la configuration DNS", os="linux", risk="low", admin=False,
                           steps=["Afficher les serveurs DNS actifs."], command="resolvectl status", rollback="Aucune modification."),
    "WIN-SFC": dict(title="Vérifier l'intégrité des fichiers système (lecture)", os="windows", risk="low", admin=True,
                    steps=["Ouvrir PowerShell en administrateur.", "Lancer la vérification (peut durer plusieurs minutes)."],
                    command="sfc /verifyonly", rollback="Aucune modification (mode vérification seule)."),
    "WIN-SVC-QUERY": dict(title="Afficher l'état d'un service", os="windows", risk="low", admin=False,
                          steps=["Remplacer <service> par le nom du service."], command="Get-Service -Name <service> | Format-List *",
                          rollback="Aucune modification."),
    "WIN-SVC-RESTART": dict(title="Redémarrer un service", os="windows", risk="medium", admin=True,
                            steps=["Vérifier les dépendances : sc qc <service>.", "Exécuter la commande dans PowerShell administrateur."],
                            command="Restart-Service -Name <service>", rollback="Start-Service -Name <service> ; consulter les événements 7000-7034 en cas d'échec."),
    "WIN-DISK-HEALTH": dict(title="Vérifier l'état du disque", os="windows", risk="low", admin=True,
                            steps=["Sauvegarder les données importantes avant toute réparation."],
                            command="Get-PhysicalDisk | Select FriendlyName,HealthStatus,OperationalStatus", rollback="Aucune modification."),
    "WIN-DNS-CONFIG": dict(title="Afficher la configuration DNS", os="windows", risk="low", admin=False,
                           steps=["Afficher les serveurs DNS configurés."], command="Get-DnsClientServerAddress", rollback="Aucune modification."),
}

# Mots-clés qui ne doivent JAMAIS apparaître dans une commande du catalogue (garde-fou de test).
FORBIDDEN_TOKENS = ("rm -rf", "format ", "mkfs", "del /f", "Remove-Item", "dd if=", "chmod -R", "icacls", "| sh", "| bash", "iex ")


def get_remediation(rem_id: str) -> dict | None:
    r = CATALOG.get(rem_id)
    return {"id": rem_id, **r} if r else None


def remediations_for(rule_remediation_ids: tuple[str, ...], os_family: str) -> list[dict]:
    out = []
    for rid in rule_remediation_ids:
        r = get_remediation(rid)
        if r and r["os"] == os_family and r["risk"] != "high":
            out.append(r)
    return out
