# HostSecFramework

HostSecFramework vérifie si un ordinateur Windows ou Linux est bien protégé. Il passe en revue des dizaines
de réglages de sécurité (mots de passe, comptes administrateurs, partage de fichiers, accès à distance,
journaux, mises à jour…) et les compare aux recommandations officielles. Il produit un rapport qui dit, point
par point, ce qui est conforme, ce qui ne l'est pas, et comment le corriger.

L'outil ne change rien sur la machine et n'y installe aucun logiciel (ni fail2ban, ni antivirus, ni agent).
Il regarde, il note, il propose : c'est à vous de décider des corrections et de les appliquer.

Version 0.2.0. Licence MIT.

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
192 Mo. HostSecFramework ne choisit pas à votre place : il donne l'avis de chaque référentiel séparément,
pour que vous voyiez où ils divergent.

L'outil sert aussi bien à un particulier ou une petite structure qui veut faire le point sur ses machines
qu'à un auditeur qui doit rendre compte à un client.

## 2. Comment ça marche

L'outil travaille en trois temps, toujours séparés :

1. Il relève les réglages de la machine et les enregistre dans un instantané, sans rien modifier.
2. Il compare cet instantané aux référentiels choisis et calcule les résultats. Cette étape peut être
   refaite plus tard, sans retoucher la machine, par exemple avec un autre niveau de sécurité.
3. Il produit un rapport et une liste de corrections proposées. Il ne les applique jamais.

Il existe deux versions de l'outil, qui fonctionnent de la même façon :

| Système | Outil | Machines prises en charge |
|---|---|---|
| Windows | `Windows/Invoke-HSFWindowsAudit.ps1` (PowerShell) | Postes de travail, serveurs, contrôleurs de domaine |
| Linux | `Linux/hsf-linux-audit.sh` (Bash) | Debian, Ubuntu, Red Hat et dérivées (Rocky, Alma, Oracle), SUSE |

L'outil tient compte du rôle de la machine : un poste de travail et un serveur ne se protègent pas de la
même façon. Sous Windows, il lit le rôle dans le système. Sous Linux, il le demande quand il tourne dans un
terminal, et sinon il le déduit : une machine avec un environnement graphique est un poste, les autres sont
des serveurs.

## 3. Les niveaux de sécurité

Vous choisissez le niveau d'exigence. Plus il est élevé, plus l'outil vérifie de réglages et plus les
valeurs attendues sont strictes.

| Niveau | Pour qui | Ce qui est vérifié |
|---|---|---|
| Essentiel | Un premier bilan rapide, ou une machine personnelle | Seulement les points les plus graves (sévérité High et Critical). ANSSI niveau Minimal, CIS niveau 1 |
| Standard (par défaut) | La plupart des machines d'une entreprise | Tous les points. ANSSI niveau Intermédiaire, CIS niveau 1 |
| Renforcé | Machines sensibles : serveurs exposés, postes d'administrateurs | Tous les points, avec les recommandations renforcées. ANSSI niveau Renforcé, CIS niveau 2 |
| Élevé | Systèmes critiques | Tous les points, au plus haut niveau d'exigence. ANSSI niveau Élevé, CIS niveau 2 |
| Maximal | Qui veut aller au-delà des référentiels | Le niveau Élevé, plus des ajouts de durcissement proposés par l'outil |

Microsoft et la DISA STIG n'ont pas de niveaux : leurs recommandations s'appliquent quel que soit le
niveau choisi.

Les ajouts du niveau Maximal sont des mesures utiles qu'aucun référentiel officiel n'exige à ce niveau :

| Système | Ajout |
|---|---|
| Linux | Protection contre les tentatives de connexion répétées (fail2ban, sshguard ou CrowdSec) |
| Linux | Connexion SSH par clé seulement, sans mot de passe |
| Linux | Mises à jour de sécurité automatiques (unattended-upgrades ou dnf-automatic) |
| Linux | Contrôle des périphériques USB (USBGuard) |
| Windows | Trafic NTLM sortant refusé, pour imposer Kerberos |
| Windows | Sysmon installé, pour un journal détaillé de l'activité |

L'outil vérifie ces ajouts et propose la correction, sans rien installer. Aux autres niveaux, ils figurent
dans le rapport comme « non applicables », avec la mention « évalué au niveau Maximal » : on voit ce qu'on
pourrait encore renforcer.

Pour choisir un niveau :

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1 -Level Renforce
```

```bash
./Linux/hsf-linux-audit.sh --level renforce
```

Les valeurs possibles sont `Essentiel`, `Standard`, `Renforce`, `Eleve` et `Maximal` (sous Linux, en
minuscules ou avec accents). L'assistant interactif (section 5) pose aussi la question.

## 4. Choisir à la carte

Si un niveau ne vous convient pas tel quel, vous pouvez composer votre propre sélection.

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

Ces options se combinent avec un niveau : par exemple `--level renforce --category SSH`. Une sélection
partielle est toujours signalée dans le rapport, pour qu'on ne la prenne pas pour un audit complet.

### Avec l'interface graphique

Ouvrez [l'interface graphique](docs/composer.html) (`docs/composer.html`, double-clic sur le fichier). La page fonctionne hors ligne et
n'envoie rien sur Internet. Vous y choisissez le système, le niveau, les familles et, si besoin, les règles
une par une ; chaque règle est expliquée, avec sa gravité et les référentiels qui la demandent. La page
prépare le fichier de sélection (`hsf-selection.conf` pour Linux, `hsf-selection.psd1` pour Windows) et la
commande à lancer :

```bash
./Linux/hsf-linux-audit.sh --selection hsf-selection.conf
```

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1 -SelectionPath .\hsf-selection.psd1
```

Le fichier contient aussi le niveau choisi. En ligne de commande, l'assistant interactif (`-I` /
`-Interactive`) propose les mêmes choix sous forme de listes à cocher.

## 5. Mode d'emploi

### Récupérer l'outil

Téléchargez le dépôt (bouton « Code » puis « Download ZIP » sur GitHub, ou `git clone`) et décompressez-le.
Aucune installation n'est nécessaire.

### Sous Windows

Il faut Windows PowerShell 5.1 (présent sur tous les Windows récents) ou PowerShell 7.2 et plus.

Ouvrez PowerShell dans le dossier de l'outil, puis :

```powershell
# Le plus simple : l'assistant pose les questions une à une
.\Windows\Invoke-HSFWindowsAudit.ps1 -Interactive

# Ou directement : audit de cette machine au niveau Standard
.\Windows\Invoke-HSFWindowsAudit.ps1

# Ou ciblé : seulement l'accès à distance (RDP, WinRM), au niveau Renforcé
.\Windows\Invoke-HSFWindowsAudit.ps1 -Level Renforce -Category RDP,WINRM
```

Si Windows refuse d'exécuter le script, autorisez-le pour la session en cours seulement :
`Set-ExecutionPolicy -Scope Process Bypass`.

Sans droits d'administrateur, l'outil fonctionne mais certains points ne peuvent pas être lus : ils
apparaissent comme « non évalués », avec la raison. L'aide complète s'affiche avec
`Get-Help .\Windows\Invoke-HSFWindowsAudit.ps1 -Full`.

### Sous Linux

Il faut Bash 4.3 ou plus, présent sur toutes les distributions récentes.

```bash
# Le plus simple : l'assistant pose les questions une à une
./Linux/hsf-linux-audit.sh -I

# Ou directement : audit de cette machine au niveau Standard
./Linux/hsf-linux-audit.sh

# Ou ciblé : seulement l'accès à distance (SSH), au niveau Renforcé
./Linux/hsf-linux-audit.sh --level renforce --category SSH
```

Lancé dans un terminal, l'outil demande si la machine est un poste de travail ou un serveur ; appuyez sur
Entrée pour garder la réponse proposée. Lancé sans `sudo`, il fonctionne mais certains points sont « non
évalués ». L'aide complète s'affiche avec `./Linux/hsf-linux-audit.sh -h`.

### Où trouver les résultats

À la fin, l'outil affiche le dossier des résultats. Par défaut :

- Windows : `%LOCALAPPDATA%\HostSecFramework\` ;
- Linux : `~/.local/share/hostsecframework/`, ou `/var/lib/hostsecframework/` si l'outil tourne en root.

Ouvrez `report.html` dans un navigateur. On peut choisir un autre dossier avec `-OutputPath` (Windows) ou
`-o` (Linux).

### Refaire l'analyse sans relancer la collecte

L'instantané reste dans le dossier des résultats. On peut le réévaluer avec un autre niveau ou une autre
sélection, sans toucher à la machine :

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1 -FromSnapshot <dossier des résultats>\snapshot -Level Renforce
```

```bash
./Linux/hsf-linux-audit.sh -s <dossier des résultats>/snapshot --level renforce
```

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
| Non applicable (`NotApplicable`) | Le point ne concerne pas cette machine (rôle, système, niveau choisi) |
| Non évalué (`NotEvaluated`) | Le réglage n'a pas pu être lu ; la raison est indiquée. Ce n'est jamais compté comme conforme |
| Dérogation (`Exception`) | L'écart est connu et accepté pour une durée limitée (section 7) |

Le score de risque va de 0 à 100 : plus il est haut, plus il y a à faire. Chaque écart compte selon sa
gravité (Critical 40, High 15, Medium 5, Low 1), par famille de contrôles, et le score de la machine est
celui de sa famille la plus exposée. L'indice de conformité, en pourcentage, est la part de points
conformes parmi ceux qui ont pu être jugés. Le rapport donne aussi un indice pour chaque référentiel.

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
`exceptions.example.conf`) et sélection. Copiez-les hors du dossier de l'outil avant de les remplir. La
fiche de mission peut aussi fixer le niveau ANSSI et le niveau CIS ; l'option `-Level` / `--level` l'emporte
sur elle.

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

Il ne modifie jamais la machine auditée. Sous Windows, il lit le registre et l'état du système ; il crée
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
machine. HostSecFramework réutilise leurs données, montre tous les référentiels côte à côte, n'installe rien
sur les machines et ne modifie jamais rien.

## 9. Limites connues

- L'outil Windows passe ses tests (évaluation des instantanés de test, avec PowerShell 7.4), mais n'a pas
  encore tourné sur une vraie machine Windows, ni sous Windows PowerShell 5.1.
- L'outil Linux est testé sur Ubuntu 24.04 et sur des instantanés Red Hat 9 et Debian 12. SUSE et les
  dérivées de Red Hat sont reconnues mais pas testées.
- Sous Windows, les valeurs de référence sont celles de Windows Server 2025 et Windows 11. Un Windows Server
  2019 ou 2022, ou un Windows 10, est comparé à ces versions. Un réglage absent d'une version de Windows est
  marqué non applicable.
- Sous Linux, sans systemd, l'état des services n'est pas évalué. La recherche des répertoires modifiables
  par tous est limitée à 2 minutes par disque (`--quick` la saute) ; si elle est interrompue sans rien
  trouver, le point est marqué non évalué.
- Certains seuils, comme l'âge maximal des mises à jour (45 jours), sont des propositions de l'outil et non
  des valeurs officielles. Ils se règlent dans la fiche de mission.

## 10. Licence et contributions

HostSecFramework est distribué sous licence MIT (voir [LICENSE](LICENSE)). Il reprend des données de
HardeningKitty et de ComplianceAsCode, dont les mentions de licence figurent dans [NOTICE](NOTICE).

Pour lancer les tests, régénérer les catalogues de règles ou contribuer, voir
[CONTRIBUTING.md](CONTRIBUTING.md).

Cette documentation et l'interface graphique existent aussi sous forme de petit site, dans le dossier
`docs/` : [documentation](docs/index.html) et [composition d'un audit](docs/composer.html). Le dossier
s'ouvre directement depuis le disque et peut être hébergé tel quel sur n'importe quel serveur de pages
statiques (GitHub Pages, par exemple, avec le dossier `docs/` comme source).
