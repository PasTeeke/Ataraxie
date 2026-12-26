# Historique des versions

## 1.2.0 (2026-12-26)

Plus de corrections automatiques sous Windows et Linux, et Docker.

### Nouveautés

- Durcissement Windows : les droits utilisateur sont corrigés automatiquement (secedit), avec sauvegarde et
  retour arrière. Un droit qui doit contenir des comptes les reçoit sans perdre les autres ; un droit
  réservé (« Déboguer des programmes ») ne garde que les comptes admis.
- Durcissement Windows : nouvelles corrections automatiques, avec sauvegarde de l'état d'origine et retour
  arrière : compte Invité désactivé, taille des journaux Sécurité, Application et Système (seulement agrandie),
  protection en temps réel de Defender, règle ASR LSASS en blocage, pare-feu actif et entrées bloquées par
  défaut sur les trois profils, spouleur arrêté sur les contrôleurs de domaine, exécution automatique
  désactivée.
- Durcissement Linux : nouvelles corrections automatiques, avec sauvegarde et retour arrière :
  `/etc/login.defs` (PASS_MAX_DAYS, ENCRYPT_METHOD, UMASK), sudo (`use_pty`, journal, délai de
  réauthentification, vérifié par `visudo`), déconnexion après inactivité du shell et de SSH, core dumps
  interdits, Ctrl+Alt+Suppr masqué, journaux persistants (journald), droits de `grub.cfg`. Quand plusieurs
  référentiels fixent une plage ou une liste, la valeur posée est la moins gênante qui les satisfait tous.
- Docker (Linux) : nouvelle famille DOCKER, 12 règles « cible Ataraxie » (thèmes du CIS Docker Benchmark et du
  guide de l'ANSSI, sans numéro) : réglages du démon, userns-remap, API sur TCP sans TLS (Critical), socket,
  groupe docker, conteneurs privilégiés, en root, sur le réseau de l'hôte ou avec le socket monté. La collecte
  reste en lecture seule ; sans Docker, les règles sont non applicables. Le durcissement règle `daemon.json`
  (live-restore activé par rechargement avant le redémarrage, retour arrière si Docker ne repart pas).

### Limites connues

- Le durcissement n'a été testé que sur des systèmes simulés : essayez-le d'abord sur une machine de test.
- Restent manuels : administrateurs locaux, LAPS, BitLocker, VBS et Credential Guard, PowerShell 2.0 sous
  Windows ; PAM, montages, auditd, mot de passe GRUB, algorithmes SSH sous Linux ; conteneurs Docker (à
  recréer). Ils figurent dans la liste à cocher du rapport.
- Les règles Docker ne citent pas encore les numéros du CIS Docker Benchmark ni du guide de l'ANSSI.

## 1.1.0 (2026-12-25)

L'audit vérifie tout ; le durcissement corrige, au niveau choisi, avec retour arrière.

### Nouveautés

- Durcissement Windows (`Invoke-HSFWindowsHarden.ps1`) : corrige les écarts d'un audit, par niveau,
  en totalité (`-All`) ou selon un fichier de l'interface. Registre et stratégie d'audit ; au niveau
  Maximal, installation de Sysmon (téléchargé chez Microsoft ou fourni avec `-SysmonPath`, signature
  Microsoft vérifiée).
- Durcissement Linux (`hsf-linux-harden.sh`) : refait un audit puis corrige, par niveau, en totalité ou
  selon un fichier de l'interface. Paramètres noyau, options SSH (vérifiées par `sshd -t`, retirées si
  refusées), modules, services inutiles et, au niveau Maximal, installation de fail2ban, des mises à jour
  automatiques et d'USBGuard.
- Pour les deux : aperçu par défaut, application après confirmation (`-Apply` / `--apply`) avec sauvegarde
  de chaque valeur d'origine, retour arrière (`-Restore` / `--restore`) et journal chaîné.
- Rapport HTML du durcissement (`harden-report-*.html`) : corrections prévues ou appliquées par famille,
  commande de retour arrière, liste à cocher imprimable des corrections manuelles, des plus graves aux
  moins graves.
- Matrice de score dans l'audit : par famille, score de risque, nombre d'écarts et indice de chaque
  référentiel, dans le rapport et dans `results.json` (champ `Matrix`, ajouté au schéma).
- Interface `ui/` : elle compose désormais un durcissement. Elle peut charger le `results.json` d'un audit
  pour n'afficher et ne cocher que les écarts de la machine, choisit les règles par niveau, famille ou une
  à une, et produit le fichier lu par les scripts de durcissement avec les commandes à copier.

### Changements

- L'audit vérifie toujours tout, au niveau le plus exigeant (ANSSI Élevé, CIS niveau 2, ajouts compris).
  Chaque constat garde l'avis de chaque référentiel. L'option `--level` / `-Level` est retirée de l'audit
  (code HSF.CONF.038) : les niveaux servent au durcissement.
- Rapports d'audit redessinés (bandeau « En bref », identité de l'interface), constats rangés par famille ;
  le rapport s'intitule « Rapport d'audit ». Sans fiche de mission, il indique « Audit libre, sans fiche de
  mission ».

### Corrections

- Linux : sous Bash 5.2, le texte des rapports contenant `<`, `>` ou `&` était mal échappé (par exemple
  `passwd -l <compte>`).

### Limites connues

- Le durcissement n'a été testé que sur des systèmes simulés : à essayer d'abord sur une machine de test.
- Restent manuels : droits utilisateur (corrigés en 1.2.0), LAPS, administrateurs locaux, BitLocker, pare-feu sous Windows ;
  PAM, sudo, `login.defs`, montages, auditd, GRUB sous Linux. Ils figurent dans la liste à cocher du
  rapport.
- Sysmon est installé avec sa configuration par défaut ; les PC Windows ARM ne sont pas pris en charge.
- WinRM et les serveurs Windows ne sont pas encore validés sur machine réelle.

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
