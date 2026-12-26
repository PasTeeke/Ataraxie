# Ataraxie

Ataraxie vérifie si un ordinateur Windows ou Linux est bien protégé, puis aide à le corriger. Il passe en
revue des dizaines de réglages de sécurité (mots de passe, comptes administrateurs, partage de fichiers, accès
à distance, journaux, mises à jour, Docker…) et les compare aux recommandations officielles.

Il se compose de deux outils séparés :

- l'audit, qui lit la machine sans rien y changer et produit un rapport : ce qui est conforme, ce qui ne
  l'est pas, et comment le corriger ;
- le durcissement, qui applique les corrections que vous choisissez (un niveau, tout, ou une sélection
  préparée avec l'interface), après confirmation, en sauvegardant chaque réglage d'origine pour pouvoir
  revenir en arrière.

Rien n'est installé pour faire tourner Ataraxie : ce sont des scripts à lancer depuis leur dossier.

Version 1.2.0. Licence MIT. Historique des versions : [CHANGELOG.md](CHANGELOG.md).

## Sommaire

1. [À quoi ça sert](#1-à-quoi-ça-sert)
2. [Comment ça marche](#2-comment-ça-marche)
3. [Les niveaux de sécurité](#3-les-niveaux-de-sécurité)
4. [Choisir à la carte](#4-choisir-à-la-carte)
5. [Mode d'emploi](#5-mode-demploi)
6. [Lire les résultats](#6-lire-les-résultats)
7. [Usage professionnel : audits et missions](#7-usage-professionnel--audits-et-missions)
8. [Ce que l'outil fait et ne fait pas](#8-ce-que-loutil-fait-et-ne-fait-pas)
9. [Limites connues](#9-limites-connues)
10. [Licence et contributions](#10-licence-et-contributions)

## 1. À quoi ça sert

Un ordinateur sorti de la boîte, ou installé avec les réglages par défaut, laisse souvent des portes
ouvertes : un ancien protocole réseau activé, un mot de passe administrateur identique sur toutes les
machines, des journaux trop petits pour retracer une attaque. « Durcir » une machine, c'est refermer ces
portes.

Plusieurs organismes publient des listes de réglages recommandés. On les appelle des référentiels :

| Référentiel | Qui le publie | Utilisé pour |
|---|---|---|
| ANSSI | Agence nationale de la sécurité des systèmes d'information (France) | Windows et Linux |
| Microsoft Security Baseline | Microsoft | Windows |
| CIS Benchmarks | Center for Internet Security | Windows et Linux |
| DISA STIG | Agence de défense des systèmes d'information (États-Unis) | Linux |

Ces référentiels ne sont pas toujours d'accord entre eux. Par exemple, pour la taille du journal de
sécurité d'un serveur Windows, l'ANSSI recommande 1 Go alors que Microsoft et le CIS se contentent de
192 Mo. Ataraxie ne choisit pas à votre place : il donne l'avis de chaque référentiel séparément,
pour que vous voyiez où ils divergent.

L'outil sert aussi bien à un particulier ou une petite structure qui veut faire le point sur ses machines
qu'à un auditeur qui doit rendre compte à un client.

## 2. Comment ça marche

L'outil travaille en trois temps, toujours séparés :

1. Il relève les réglages de la machine et les enregistre dans un instantané, sans rien modifier.
2. Il compare cet instantané aux référentiels choisis et calcule les résultats. Cette étape peut être
   refaite plus tard, sans retoucher la machine, par exemple avec d'autres dérogations.
3. Il produit un rapport et une liste de corrections proposées.
4. Sur votre demande seulement, le durcissement applique les corrections choisies, après une sauvegarde qui
   permet de tout remettre comme avant.

| Système | Audit | Durcissement | Machines prises en charge |
|---|---|---|---|
| Windows | `Windows/Invoke-HSFWindowsAudit.ps1` (PowerShell) | `Windows/Invoke-HSFWindowsHarden.ps1` | Postes de travail, serveurs, contrôleurs de domaine |
| Linux | `Linux/hsf-linux-audit.sh` (Bash) | `Linux/hsf-linux-harden.sh` | Debian, Ubuntu, Red Hat et dérivées (Rocky, Alma, Oracle), SUSE |

L'interface `ui/index.html`, une page à ouvrir dans un navigateur, sert à choisir les corrections et
prépare le fichier à donner au durcissement.

L'outil tient compte du rôle de la machine : un poste de travail et un serveur ne se protègent pas de la
même façon. Sous Windows, il lit le rôle dans le système. Sous Linux, il le demande quand il tourne dans un
terminal, et sinon il le déduit : une machine avec un environnement graphique est un poste, les autres sont
des serveurs.

## 3. Les niveaux de sécurité

L'audit vérifie toujours tout, au niveau le plus exigeant. Pour chaque point, le rapport indique ce que
demande chaque référentiel et à quel niveau : vous voyez ainsi ce qui relève du minimum et ce qui relève
d'un durcissement poussé.

Les niveaux décrivent jusqu'où durcir une machine : ils servent au durcissement (section 5).

| Niveau | Pour qui | Ce que couvre la correction |
|---|---|---|
| Essentiel | Un premier bilan rapide, ou une machine personnelle | Seulement les points les plus graves (sévérité High et Critical). ANSSI niveau Minimal, CIS niveau 1 |
| Standard | La plupart des machines d'une entreprise | Tous les points. ANSSI niveau Intermédiaire, CIS niveau 1 |
| Renforcé | Machines sensibles : serveurs exposés, postes d'administrateurs | Tous les points, avec les recommandations renforcées. ANSSI niveau Renforcé, CIS niveau 2 |
| Élevé | Systèmes critiques | Tous les points, au plus haut niveau d'exigence. ANSSI niveau Élevé, CIS niveau 2 |
| Maximal | Qui veut aller au-delà des référentiels | Le niveau Élevé, plus des ajouts de durcissement proposés par l'outil, logiciels compris |

Microsoft et la DISA STIG n'ont pas de niveaux : leurs recommandations valent pour tous les niveaux.

Les ajouts sont des mesures utiles qu'aucun référentiel officiel n'exige. L'audit les vérifie toujours :

| Système | Ajout |
|---|---|
| Linux | Protection contre les tentatives de connexion répétées (fail2ban, sshguard ou CrowdSec) |
| Linux | Connexion SSH par clé seulement, sans mot de passe |
| Linux | Mises à jour de sécurité automatiques (unattended-upgrades ou dnf-automatic) |
| Linux | Contrôle des périphériques USB (USBGuard) |
| Windows | Trafic NTLM sortant refusé, pour imposer Kerberos |
| Windows | Sysmon installé, pour un journal détaillé de l'activité |

## 4. Choisir à la carte

Par défaut, l'audit vérifie tout. Vous pouvez aussi le restreindre à certaines familles ou à certaines règles.

Choisir les familles de contrôles :

| Windows | Linux | Ce que vérifie la famille |
|---|---|---|
| LAPS | | Mot de passe de l'administrateur local, différent sur chaque machine |
| ADMIN | ACC | Comptes administrateurs et comptes utilisateurs, mots de passe |
| | SUDO | Droits d'administration délégués (`sudo`) |
| SMB | | Partage de fichiers Windows (signature, ancien protocole SMBv1) |
| LSA, NTLM, KRB, LDAP | | Protection des identifiants et des protocoles d'authentification |
| VBS | | Protections matérielles de Windows (Credential Guard, HVCI) |
| RDP, WINRM | SSH | Accès à distance |
| NET | NET | Réseau et pare-feu |
| UAC | | Contrôle des élévations de droits |
| LOG, AUDIT | LOG | Journaux et traçabilité |
| DEF | MAC | Antivirus et règles de protection (Windows), SELinux et AppArmor (Linux) |
| | KRN, FS, BOOT | Noyau, systèmes de fichiers, démarrage |
| SYS | SVC, UPD, INT, CRY | Système à jour et supporté, services, intégrité, chiffrement |
| | DOCKER | Docker, s'il est installé : réglages du démon, API réseau, socket, groupe docker, conteneurs en cours (privilégiés, en root, réseau de l'hôte, socket monté) |

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1 -Category LAPS,ADMIN,SMB
```

```bash
./Linux/hsf-linux-audit.sh --category SSH,ACC,UPD
```

D'autres options affinent la sélection :

| Windows | Linux | Effet |
|---|---|---|
| `-MinimumSeverity High` | `--min-severity high` | Ne garder que les points d'une gravité donnée et au-dessus |
| `-RuleId LSA-001,SMB-*` | `--rule KRN-002,SSH-*` | Ajouter des règles précises, quelle que soit leur gravité |
| `-ExcludeRuleId ADM-004` | `--exclude-rule SSH-011` | Retirer des règles |
| `-Referential ANSSI,CIS` | `-r ANSSI,CIS` | Choisir les référentiels qui comptent pour le résultat |
| `-SaveSelectionPath ma-selection.psd1` | `--save-selection ma-selection.conf` | Enregistrer sa sélection |
| `-SelectionPath ma-selection.psd1` | `--selection ma-selection.conf` | Réutiliser une sélection enregistrée |

Une sélection partielle est toujours signalée dans le rapport, pour qu'on ne la prenne pas pour un audit
complet.

### Avec l'interface graphique

L'interface sert à composer un durcissement (section 5). Ouvrez `ui/index.html` dans un navigateur
(double-clic sur le fichier), ou la version en ligne si elle est hébergée. La page fonctionne hors ligne,
n'exécute rien et n'envoie rien sur Internet.

Vous pouvez y charger le `results.json` d'un audit : la page affiche alors l'état de chaque règle sur la
machine (en écart, conforme…) et ne coche que les écarts. Vous choisissez le niveau, les familles et, si
besoin, les règles une par une ; chaque règle est expliquée, avec sa gravité, les référentiels qui la
demandent et le niveau à partir duquel elle est corrigée. La page prépare le fichier de durcissement
(`hsf-durcissement.conf` pour Linux, `hsf-durcissement.psd1` pour Windows) et les commandes à copier :

```bash
sudo ./Linux/hsf-linux-harden.sh --selection hsf-durcissement.conf
```

```powershell
.\Windows\Invoke-HSFWindowsHarden.ps1 -ResultsPath .\results.json -SelectionPath .\hsf-durcissement.psd1
```

Ces commandes affichent le plan sans rien modifier ; ajoutez `--apply` / `-Apply` pour appliquer.

## 5. Mode d'emploi

### En bref

1. Récupérez l'outil (ci-dessous).
2. Lancez l'audit et ouvrez `report.html`.
3. Choisissez quoi corriger : un niveau, ou une sélection préparée avec l'interface `ui/index.html`.
4. Lancez le durcissement sans `-Apply` / `--apply` pour voir ce qu'il ferait, puis avec pour appliquer.
5. Relancez l'audit pour vérifier. En cas de problème, `-Restore` / `--restore` remet tout comme avant.

### Récupérer l'outil

Téléchargez le dépôt (bouton « Code » puis « Download ZIP » sur GitHub, ou la page « Releases ») et
décompressez-le, ou utilisez `git clone`. Il n'y a rien à installer.

| Pour | Il faut |
|---|---|
| L'audit Windows | Windows PowerShell 5.1 (présent sur tous les Windows récents) ou PowerShell 7.2 et plus |
| L'audit Linux | Bash 4.3 ou plus, présent sur toutes les distributions récentes |
| Un audit complet | Les droits d'administrateur (Windows) ou root (Linux, avec `sudo`) ; sans eux, certains points sont « non évalués » |
| Le durcissement | Les droits d'administrateur ou root, toujours |
| Le niveau Maximal | Un accès à Internet pour télécharger Sysmon (Windows) ou installer fail2ban, USBGuard et les mises à jour automatiques (Linux) |
| Durcir Docker | `jq`, si `/etc/docker/daemon.json` existe déjà |

### Sous Windows

Ouvrez PowerShell dans le dossier de l'outil. Un fichier téléchargé sur Internet est bloqué par Windows :
débloquez-le une fois, puis autorisez les scripts pour la fenêtre en cours seulement :

```powershell
Get-ChildItem -Recurse | Unblock-File
Set-ExecutionPolicy -Scope Process Bypass
```

Puis :

```powershell
# Le plus simple : l'assistant pose les questions une à une
.\Windows\Invoke-HSFWindowsAudit.ps1 -Interactive

# Ou directement : audit complet de cette machine
.\Windows\Invoke-HSFWindowsAudit.ps1

# Ou ciblé : seulement l'accès à distance (RDP, WinRM)
.\Windows\Invoke-HSFWindowsAudit.ps1 -Category RDP,WINRM
```

Sans droits d'administrateur, l'outil fonctionne mais certains points ne peuvent pas être lus : ils
apparaissent comme « non évalués », avec la raison. L'aide complète s'affiche avec
`Get-Help .\Windows\Invoke-HSFWindowsAudit.ps1 -Full`.

### Sous Linux

Ouvrez un terminal dans le dossier de l'outil. Si les scripts ne sont pas exécutables après le
téléchargement, rendez-les exécutables une fois : `chmod +x Linux/*.sh`.

```bash
# Le plus simple : l'assistant pose les questions une à une
./Linux/hsf-linux-audit.sh -I

# Ou directement : audit complet de cette machine
./Linux/hsf-linux-audit.sh

# Ou ciblé : seulement l'accès à distance (SSH)
./Linux/hsf-linux-audit.sh --category SSH
```

Lancé dans un terminal, l'outil demande si la machine est un poste de travail ou un serveur ; appuyez sur
Entrée pour garder la réponse proposée. Lancé sans `sudo`, il fonctionne mais certains points sont « non
évalués ». L'aide complète s'affiche avec `./Linux/hsf-linux-audit.sh -h`.

### Où trouver les résultats

À la fin, l'outil affiche le dossier des résultats. Par défaut :

- Windows : `%LOCALAPPDATA%\Ataraxie\` ;
- Linux : `~/.local/share/ataraxie/`, ou `/var/lib/ataraxie/` si l'outil tourne en root.

Ouvrez `report.html` dans un navigateur. On peut choisir un autre dossier avec `-OutputPath` (Windows) ou
`-o` (Linux).

### Refaire l'analyse sans relancer la collecte

L'instantané reste dans le dossier des résultats. On peut le réévaluer avec d'autres dérogations ou une
autre sélection, sans toucher à la machine :

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1 -FromSnapshot <dossier des résultats>\snapshot -Category RDP,WINRM
```

```bash
./Linux/hsf-linux-audit.sh -s <dossier des résultats>/snapshot --category SSH
```

### Désinstaller

Il n'y a rien à désinstaller : supprimez le dossier de l'outil et, si vous n'en avez plus besoin, le dossier
des résultats. Si vous avez appliqué un durcissement et voulez revenir en arrière, lancez la restauration
avant de supprimer ses sauvegardes.

### Durcir une machine Windows

Après un audit, `Invoke-HSFWindowsHarden.ps1` corrige les écarts trouvés sur cette machine. Il part du
`results.json` de l'audit et ne touche qu'aux règles en écart. Trois façons de choisir ce qu'il corrige :

```powershell
# Un niveau (Essentiel, Standard, Renforce, Eleve ou Maximal)
.\Windows\Invoke-HSFWindowsHarden.ps1 -ResultsPath C:\Ataraxie-test\results.json -Level Standard

# Tout ce qui peut l'être (niveau Maximal)
.\Windows\Invoke-HSFWindowsHarden.ps1 -ResultsPath C:\Ataraxie-test\results.json -All

# Un fichier préparé avec l'interface (niveau, familles, règles)
.\Windows\Invoke-HSFWindowsHarden.ps1 -ResultsPath C:\Ataraxie-test\results.json -SelectionPath .\hsf-durcissement.psd1
```

Par défaut, rien n'est modifié : l'outil affiche les corrections prévues et les enregistre dans
`harden-plan-*.json`. Pour les appliquer, ajoutez `-Apply`, dans une session PowerShell en administrateur ;
l'outil demande une confirmation (o, oui, y ou yes). Avant chaque changement, il sauvegarde la valeur d'origine dans
`harden-backup-*.json`. Pour tout remettre comme avant :

```powershell
.\Windows\Invoke-HSFWindowsHarden.ps1 -Restore C:\Ataraxie-test\harden-backup-20261226-101500.json
```

Relancez ensuite l'audit pour vérifier. Certains réglages ne prennent effet qu'après un redémarrage.

Chaque passage écrit aussi un rapport `harden-report-*.html` à ouvrir dans un navigateur : les corrections
prévues ou appliquées, famille par famille, la commande de retour arrière, puis la liste à cocher de ce qui
reste à faire à la main, des points les plus graves aux moins graves, avec la marche à suivre. Elle
s'imprime telle quelle.

Ce qui est corrigé automatiquement : les valeurs de registre, la stratégie d'audit, les droits utilisateur
(par exemple « Interdire l'accès à cet ordinateur à partir du réseau » pour les comptes locaux, ou
« Déboguer des programmes » réservé aux Administrateurs), le compte Invité désactivé, la taille des journaux
d'événements (seulement agrandie), Microsoft Defender (protection en temps réel, règle ASR contre le vol
d'identifiants dans LSASS), le pare-feu actif et bloquant les connexions entrantes par défaut sur les trois
profils, le spouleur d'impression sur les contrôleurs de domaine, l'exécution automatique et, au niveau
Maximal, l'installation de Sysmon.
Pour un droit, l'outil ajoute les comptes exigés sans retirer ceux déjà présents, ou retire seulement ceux
qu'aucun référentiel n'admet. Le reste (LAPS, administrateurs locaux, BitLocker, VBS et
Credential Guard, version de Windows, correctifs…) figure au plan comme correction manuelle, avec la marche à
suivre. Quand les référentiels retenus demandent des valeurs différentes, l'outil
pose celle qui les satisfait tous ; s'ils se contredisent, la règle passe en correction manuelle.

Sysmon est téléchargé chez Microsoft (download.sysinternals.com), sa signature Microsoft est vérifiée,
puis il est installé avec sa configuration par défaut. Sur une machine sans accès à ce site, téléchargez
`Sysmon.zip` avec un navigateur et indiquez-le : `-SysmonPath C:\Users\vous\Downloads\Sysmon.zip`. Le retour
arrière désinstalle Sysmon s'il n'était pas là avant ; un Sysmon déjà installé n'est jamais retiré.

Certains réglages peuvent couper un accès : refuser NTLM peut casser des partages anciens, durcir le Bureau
à distance peut couper une session, et interdire aux comptes locaux l'accès réseau ou le Bureau à distance
bloque l'administration à distance par un compte local (prévoyez un compte du domaine). Activer le pare-feu
ou bloquer les connexions entrantes coupe les services qui n'ont pas de règle d'autorisation : vérifiez celles
du Bureau à distance et de vos applications avant. Essayez toujours d'abord sur une machine de test, et gardez la
sauvegarde. En domaine, une stratégie de groupe peut remettre ses propres valeurs : corrigez alors la GPO.

### Durcir une machine Linux

`hsf-linux-harden.sh` refait un audit de la machine, puis corrige les écarts trouvés. Les mêmes trois façons de
choisir :

```bash
sudo ./Linux/hsf-linux-harden.sh --level standard
```

```bash
sudo ./Linux/hsf-linux-harden.sh --all
```

```bash
sudo ./Linux/hsf-linux-harden.sh --selection hsf-durcissement.conf
```

Par défaut, rien n'est modifié : l'outil affiche les corrections prévues et les enregistre dans
`harden-plan-*.tsv`. Ajoutez `--apply` pour les appliquer ; l'outil demande une confirmation (o, oui, y ou yes). Avant chaque
changement, il sauvegarde les fichiers et les réglages touchés dans un dossier `harden-backup-*`. Pour tout
remettre comme avant :

```bash
sudo ./Linux/hsf-linux-harden.sh --restore /var/lib/ataraxie/harden-20261226-101500/harden-backup-20261226-101500
```

Ce qui est corrigé automatiquement :

- les paramètres du noyau, dans `/etc/sysctl.d/99-ataraxie.conf`, appliqués aussitôt ;
- les options SSH, dans `/etc/ssh/sshd_config.d/00-ataraxie.conf` : la configuration est vérifiée par
  `sshd -t` avant le rechargement, et retirée aussitôt si elle est refusée ;
- les modules du noyau inutiles, interdits dans `/etc/modprobe.d/ataraxie.conf` ;
- les services inutiles (avahi, cups, rpcbind), arrêtés et désactivés ;
- `/etc/login.defs` (durée de vie des mots de passe, méthode de chiffrement, UMASK), pour les comptes créés
  et les mots de passe changés ensuite ;
- sudo (`use_pty`, journal `/var/log/sudo.log`, délai de réauthentification), dans `/etc/sudoers.d/ataraxie` :
  le fichier est vérifié par `visudo` et retiré aussitôt s'il est refusé ;
- la déconnexion après inactivité, du shell (`TMOUT`) et des sessions SSH ;
- les core dumps interdits et la combinaison Ctrl+Alt+Suppr désactivée ;
- les journaux conservés sur disque (journald) et la configuration de GRUB réservée à root ;
- Docker, s'il est installé : `/etc/docker/daemon.json` reçoit `icc`, `no-new-privileges`, `userland-proxy` et
  `live-restore` (les clés existantes sont gardées ; `jq` est nécessaire si le fichier existe déjà). Docker est
  d'abord rechargé pour activer `live-restore`, qui garde les conteneurs en marche, puis redémarré. S'il ne
  repart pas, le fichier d'origine est remis aussitôt. Un nœud Swarm n'est pas modifié ;
- au niveau Maximal, l'installation de fail2ban (protection SSH activée), des mises à jour de sécurité
  automatiques (unattended-upgrades ou dnf-automatic) et d'USBGuard, avec la liste des périphériques
  branchés au moment du durcissement.

Les conteneurs eux-mêmes (privilégiés, en root, socket monté…) ne sont jamais modifiés : il faut les recréer,
ce qui figure dans la liste à cocher. Le reste (PAM, règles sudo existantes, partitions et options de montage, mot de passe GRUB, auditd, algorithmes SSH,
comptes…) figure au plan comme correction manuelle. Comme sous Windows, le rapport `harden-report-*.html` reprend les corrections et la liste à cocher
des corrections manuelles. Sur Red Hat et dérivées, fail2ban et USBGuard viennent souvent du dépôt EPEL, à activer avant.

Gardez une session SSH ouverte pendant le durcissement d'une machine distante : si une option SSH coupe
l'accès, cette session permet de lancer `--restore`. Avec USBGuard, un périphérique branché après coup est
bloqué tant qu'il n'est pas autorisé.

## 6. Lire les résultats

Le dossier contient :

| Fichier | À quoi il sert |
|---|---|
| `report.html` | Le rapport à lire : synthèse, score, points en écart avec l'avis de chaque référentiel |
| `remediation-plan.json` | Les corrections proposées, avec leurs risques (aucune n'est appliquée) |
| `findings.csv` | Tous les points, à ouvrir dans un tableur |
| `results.json` | Les résultats complets, pour d'autres outils |
| `journal.jsonl` | Le journal de l'exécution, protégé contre les modifications accidentelles |
| `snapshot/` | L'instantané des réglages relevés |

Chaque point reçoit un statut :

| Statut | Signification |
|---|---|
| Conforme (`Compliant`) | Le réglage respecte tous les référentiels retenus |
| Non conforme (`NonCompliant`) | Au moins un référentiel retenu n'est pas respecté |
| Non applicable (`NotApplicable`) | Le point ne concerne pas cette machine (rôle de la machine, système) |
| Non évalué (`NotEvaluated`) | Le réglage n'a pas pu être lu ; la raison est indiquée. Ce n'est jamais compté comme conforme |
| Dérogation (`Exception`) | L'écart est connu et accepté pour une durée limitée (section 7) |

Le score de risque va de 0 à 100 : plus il est haut, plus il y a à faire. Chaque écart compte selon sa
gravité (Critical 40, High 15, Medium 5, Low 1), par famille de contrôles, et le score de la machine est
celui de sa famille la plus exposée. L'indice de conformité, en pourcentage, est la part de points
conformes parmi ceux qui ont pu être jugés. Le rapport donne aussi un indice pour chaque référentiel.

Pour chaque machine, la matrice de score croise les deux : une ligne par famille (SSH, comptes, journaux…),
avec son score de risque, son nombre d'écarts et, pour chaque référentiel, la part de règles conformes dans
cette famille (par exemple « CIS 75 % (3/4) »). Une case est verte à partir de 80 %, orange de 50 à 80 %,
rouge en dessous. Elle montre d'un coup d'œil où concentrer l'effort. La même matrice figure dans
`results.json` (champ `Matrix`).

Pour chaque écart, le rapport indique la valeur relevée, la valeur attendue par chaque référentiel, la
référence exacte dans le document officiel et la correction proposée (réglage de stratégie de groupe sous
Windows, action de configuration sous Linux).

## 7. Usage professionnel : audits et missions

Pour un audit chez un client, l'outil propose un cadre plus strict.

Le profil Privilégié permet d'auditer plusieurs machines à distance (WinRM pour Windows, SSH pour Linux) avec
un compte administrateur. Il exige une fiche de mission : un petit fichier qui indique le client, les dates
de la mission, les machines autorisées, la référence de l'autorisation écrite du client et les postes depuis
lesquels l'audit peut être mené. L'outil refuse de travailler hors de ce cadre : hors des dates, sur une
machine non prévue, ou depuis un poste non approuvé sans acquittement explicite.

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1 -ExecutionProfile Privileged -MissionPath .\mission.psd1 `
    -ComputerListPath .\serveurs.txt -Credential (Get-Credential)
```

```bash
./Linux/hsf-linux-audit.sh -p privileged -m mission.conf -f hotes.txt -u auditeur --sudo
```

Des modèles commentés se trouvent dans `Windows/Config/` et `Linux/config/` : fiche de mission
(`Mission.Example.psd1`, `mission.example.conf`), dérogations (`Exceptions.Example.psd1`,
`exceptions.example.conf`) et sélection. Copiez-les hors du dossier de l'outil avant de les remplir. Même
si la fiche indique un niveau ANSSI ou CIS, l'audit vérifie tout ; le rapport précise ce que demande chaque
référentiel.

Une dérogation déclare qu'un écart est connu et accepté : elle indique la règle, les machines concernées,
la justification, le responsable, la personne qui l'a approuvée et une date de fin (12 mois au plus). Elle
est refusée sur les points les plus graves (Critical). Le fichier se passe par `-ExceptionsPath` (Windows),
`-e` (Linux) ou par la fiche de mission.

Pour la collecte SSH sous Linux, l'authentification se fait par clé, et les machines cibles doivent déjà
être connues de `known_hosts`. Rien n'est installé ni copié sur les cibles ; il leur faut Bash 3.2 ou plus
et `tar`.

Chaque exécution est tracée dans un journal où chaque ligne est liée à la précédente par une empreinte
SHA-256. Pour vérifier qu'il n'a pas été modifié :

```bash
./Linux/hsf-linux-audit.sh --verify-log <dossier des résultats>/journal.jsonl
```

(`-VerifyLog` sous Windows.)

## 8. Ce que l'outil fait et ne fait pas

L'audit ne modifie jamais la machine. Seul le durcissement le fait, et seulement avec `-Apply` / `--apply`,
après confirmation et sauvegarde. Sous Windows, l'audit lit le registre et l'état du système ; il crée
seulement deux fichiers temporaires (exports de `secedit` et d'`auditpol`), prévus pour être supprimés
aussitôt. Sous Linux, il lit des fichiers et lance des commandes de consultation ; il ne met même pas à jour
la liste des paquets.

Il ne collecte aucun secret : ni mot de passe, ni empreinte de mot de passe, ni clé de récupération
BitLocker. Sous Linux, il relève l'état des comptes sans lire le fichier des mots de passe, et la présence
d'un mot de passe de démarrage sans le lire.

Deux points demandent de la prudence en usage professionnel :

- L'option `--sudo` exige que le compte d'audit puisse lancer `bash` en root sans mot de passe : cela
  revient à lui donner tous les droits. Réservez-la à un compte dédié, n'acceptez sa clé que depuis le poste
  d'audit, et retirez la règle à la fin de la mission.
- Le journal chaîné détecte une modification accidentelle ou partielle, mais pas une réécriture complète.
  S'il doit servir de preuve, notez sa dernière empreinte ailleurs, par exemple dans le dossier de la
  mission.

Par rapport à d'autres outils : HardeningKitty compare une machine Windows à une seule liste à la fois et
sait aussi appliquer des réglages ; OpenSCAP évalue un profil par exécution et doit être installé sur chaque
machine. Ataraxie réutilise leurs données, montre tous les référentiels côte à côte, ne s'installe pas
sur les machines, et ne modifie une machine que lorsque vous lancez le durcissement.

## 9. Limites connues

- Le durcissement modifie la machine : essayez-le d'abord sur une machine de test, et gardez la sauvegarde.
- Sous Windows, les valeurs de référence sont celles de Windows Server 2025 et Windows 11. Un Windows Server
  2019 ou 2022, ou un Windows 10, est comparé à ces versions. Un réglage absent d'une version de Windows est
  marqué non applicable.
- Sous Linux, sans systemd, l'état des services n'est pas évalué. La recherche des répertoires modifiables
  par tous est limitée à 2 minutes par disque (`--quick` la saute) ; si elle est interrompue sans rien
  trouver, le point est marqué non évalué.
- Certains seuils, comme l'âge maximal des mises à jour (45 jours), sont des propositions de l'outil et non
  des valeurs officielles. Ils se règlent dans la fiche de mission.

## 10. Licence et contributions

Ataraxie est distribué sous licence MIT (voir [LICENSE](LICENSE)). Il reprend des données de
HardeningKitty et de ComplianceAsCode, dont les mentions de licence figurent dans [NOTICE](NOTICE).

Pour lancer les tests, régénérer les catalogues de règles ou contribuer, voir
[CONTRIBUTING.md](CONTRIBUTING.md).
