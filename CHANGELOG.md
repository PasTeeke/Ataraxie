# Historique des versions

## En cours

- L'audit vérifie toujours tout, au niveau le plus exigeant (ANSSI Élevé, CIS niveau 2, ajouts compris).
  Chaque constat garde l'avis de chaque référentiel. L'option `--level` / `-Level` est retirée de l'audit :
  les niveaux serviront au durcissement automatique, en préparation.
- Durcissement Windows (`Invoke-HSFWindowsHarden.ps1`) : corrige les écarts d'un audit, par niveau,
  en totalité (`-All`) ou selon un fichier de l'interface. Aperçu par défaut, `-Apply` avec confirmation et
  sauvegarde, `-Restore` pour revenir en arrière, journal chaîné. Corrige le registre et la stratégie
  d'audit ; le reste est listé en correction manuelle.
- Matrice de score dans l'audit (Windows et Linux) : par famille, score de risque, nombre d'écarts et indice
  de chaque référentiel, dans le rapport et dans `results.json` (champ `Matrix`, ajouté au schéma).
- Rapport HTML du durcissement (`harden-report-*.html`, Windows et Linux) : corrections prévues ou
  appliquées par famille, commande de retour arrière, liste à cocher imprimable des corrections manuelles,
  des plus graves aux moins graves.
- Le rapport de l'audit s'intitule désormais « Rapport d'audit » (il s'appelait « Rapport de durcissement »).
- Correction : sous Bash 5.2, le texte des rapports Linux contenant `<`, `>` ou `&` était mal échappé
  (par exemple `passwd -l <compte>`).
- Durcissement Windows, niveau Maximal : installation de Sysmon (téléchargé chez Microsoft ou fourni avec
  `-SysmonPath`, signature Microsoft vérifiée), désinstallé au retour arrière s'il était absent avant.
- Durcissement Linux (`hsf-linux-harden.sh`) : refait un audit puis corrige, par niveau, en totalité ou
  selon un fichier de l'interface. Paramètres noyau, options SSH (vérifiées par `sshd -t`), modules,
  services inutiles et, au niveau Maximal, installation de fail2ban, des mises à jour automatiques et
  d'USBGuard. Aperçu par défaut, `--apply`, sauvegarde et `--restore`.
- Interface `ui/` : elle compose désormais un durcissement. Elle peut charger le `results.json` d'un audit
  pour n'afficher et ne cocher que les écarts de la machine, choisit les règles par niveau, famille ou une
  à une, et produit le fichier lu par les scripts de durcissement avec les commandes à copier.
- Rapports HTML redessinés (bandeau « En bref », identité de l'interface) et constats rangés par famille.
- Sans fiche de mission, le rapport indique « Audit libre, sans fiche de mission ».

## 1.0.0 (2026-12-25)

Première version publique, sous le nom Ataraxie (anciennement HostSecFramework).

### Nouveautés

- Cinq niveaux de sécurité (`--level` sous Linux, `-Level` sous Windows) : Essentiel, Standard (par
  défaut), Renforcé, Élevé et Maximal. Ils règlent les niveaux ANSSI et CIS ; Essentiel ne garde que les
  points High et Critical.
- Niveau Maximal : des ajouts de durcissement qu'aucun référentiel n'exige à ce niveau. Linux :
  fail2ban (ou sshguard, CrowdSec), connexion SSH par clé seulement, mises à jour de sécurité automatiques,
  USBGuard. Windows : NTLM sortant refusé, Sysmon. Aux autres niveaux, ils figurent dans le rapport comme
  « évalués au niveau Maximal ».
- Interface graphique `ui/index.html`, hors ligne : choix du système, du niveau, des familles et des règles,
  puis téléchargement du fichier de sélection et des commandes à lancer.
- Les fichiers de sélection acceptent le niveau (`LEVEL` sous Linux, `Level` sous Windows).
- Linux : le rôle de la machine (poste ou serveur) est demandé au lancement dans un terminal, ou déduit de
  la présence d'un environnement graphique.
- README réécrit pour le grand public ; consignes de contribution dans `CONTRIBUTING.md`.
- Licence MIT, et mentions des données reprises de HardeningKitty et de ComplianceAsCode dans `NOTICE`.

### Corrections

- Windows : le catalogue de règles ne se chargeait pas (clés non citées, et taille refusée par
  `Import-PowerShellDataFile` sous Windows PowerShell 5.1). L'outil Windows ne pouvait pas démarrer.
- Linux : une recherche des répertoires modifiables par tous interrompue au bout de 2 minutes pouvait
  donner « conforme » ; elle donne maintenant « non évalué ».
- Tests : les dates des dérogations de test sont relatives au jour du test et ne périment plus.

### Limites connues

- L'outil Windows a été validé en audit local sur un poste Windows 10 sous Windows PowerShell 5.1 (collecte
  complète, sans erreur). La collecte à distance par WinRM et les serveurs (membres, contrôleurs de domaine)
  n'ont pas encore été testés sur de vraies machines ; sa suite Pester passe sous PowerShell 7.4.
- L'outil Linux n'a pas encore été testé sur de vraies machines Red Hat ou SUSE.
- Sous Windows, les valeurs de référence sont celles de Windows Server 2025 et Windows 11 ; un Windows 10
  est comparé à ces versions.

## 0.2.0

Version de développement interne (assistant interactif, sélection des contrôles par catégorie, gravité
ou règle).
