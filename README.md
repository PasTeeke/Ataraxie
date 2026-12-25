# HostSecFramework 0.2.0

HostSecFramework audite le durcissement des hôtes sans les modifier. Il s'adresse aux auditeurs et aux
équipes de sécurité qui doivent comparer des machines à plusieurs référentiels publiés, souvent en
désaccord entre eux, et rendre compte de chaque écart. Il se compose de deux outils qui partagent les mêmes
profils, la même fiche de mission, les mêmes statuts et le même format de résultats :

| Outil | Cible | Référentiels comparés |
|---|---|---|
| `Windows/Invoke-HSFWindowsAudit.ps1` | Serveurs membres, contrôleurs de domaine, postes Windows | ANSSI, Microsoft Security Baseline, CIS |
| `Linux/hsf-linux-audit.sh` | Debian/Ubuntu, RHEL et dérivées (Rocky, Alma, Oracle), SUSE | ANSSI-BP-028, CIS, DISA STIG |

État de validation : l'outil Windows n'a encore tourné sur aucune machine réelle, et ses tests Pester
n'ont pas encore été exécutés. L'outil Linux est testé sur Ubuntu 24.04 et sur des instantanés RHEL 9 et
Debian 12. SUSE et les dérivées de RHEL sont reconnues mais pas testées.

Chaque constat reçoit un verdict par référentiel, avec la référence exacte (document, version,
identifiant), la valeur que ce référentiel attend et son niveau. Chaque référentiel a son propre indice de
conformité, calculé sur ses seuls verdicts, de sorte que les désaccords restent visibles. Le statut global
d'un constat, l'indice global et le score combinent en revanche les référentiels retenus : un écart à l'un
d'eux suffit à rendre le constat non conforme.

La collecte, l'analyse et l'action sont séparées. Le profil Privilégié exige une fiche de mission ; elle
est facultative en profil Standard. Un contrôle non évalué n'est jamais compté comme conforme. Les
dérogations ont une échéance, le risque est noté par catégorie, le journal JSONL est chaîné par SHA-256 et
le plan de remédiation est proposé sans jamais être appliqué. Les résultats suivent un format commun,
décrit par `Schemas/hsf-results.schema.json`.

## 1. Démarrage rapide

### Lancement sans option

Lancé sans paramètre, chaque outil audite la machine locale en profil Standard, avec ces réglages par
défaut. Aucune fiche de mission n'est nécessaire. Sous Linux, l'outil demande seulement le rôle de la
machine quand il tourne dans un terminal (voir [Poste ou serveur](#poste-ou-serveur)).

| | Windows | Linux |
|---|---|---|
| Référentiels retenus | ANSSI, Microsoft Security Baseline, CIS | ANSSI-BP-028, CIS, DISA STIG |
| Niveau ANSSI visé | Intermédiaire | Intermédiaire |
| Niveau CIS | L1 | L1 |
| Rôle | Détecté (serveur membre, contrôleur de domaine ou poste) | Demandé dans un terminal, détecté sinon |
| Âge maximal des correctifs | 45 jours | 45 jours |

L'âge maximal des correctifs est une [cible HSF](#4-comment-les-référentiels-restent-séparés) : une
proposition de l'outil, et non une valeur officielle.

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1
```

```bash
./Linux/hsf-linux-audit.sh
```

Le rapport signale qu'aucune fiche de mission n'est rattachée. Pour viser un autre niveau ou d'autres
référentiels, on passe par `-Referential` / `-r` ou par une fiche de mission (section 3).

### Windows

Prérequis : Windows PowerShell 5.1 ou PowerShell 7.2 et plus ; Pester 5 pour les tests.

```powershell
# Assistant : listes à choix et à cocher, récapitulatif et commande équivalente avant lancement
.\Windows\Invoke-HSFWindowsAudit.ps1 -Interactive

# Audit de serveurs par WinRM, profil Privilégié
.\Windows\Invoke-HSFWindowsAudit.ps1 -ExecutionProfile Privileged -MissionPath D:\Missions\M-2026-014\Mission.psd1 `
    -ComputerListPath .\serveurs.txt -Credential (Get-Credential)

# Réévaluation hors ligne d'instantanés déjà collectés
.\Windows\Invoke-HSFWindowsAudit.ps1 -FromSnapshot <dossier d'exécution>\snapshot -Referential ANSSI

# Vérification de la chaîne du journal
.\Windows\Invoke-HSFWindowsAudit.ps1 -VerifyLog <dossier d'exécution>\journal.jsonl
```

Les autres paramètres sont `-ExceptionsPath`, `-OutputPath`, `-CatalogPath`, `-CollectOnly`,
`-ThrottleLimit` (16 par défaut), `-AcknowledgeUntrustedHost` et `-NoHtml`. L'aide complète s'obtient avec
`Get-Help .\Windows\Invoke-HSFWindowsAudit.ps1 -Full`.

La collecte WinRM passe par `Invoke-Command`. Elle exige le profil Privilégié, un compte administrateur
local sur les cibles et le port WinRM ouvert depuis le poste d'audit. Rien n'est installé sur la cible.

### Linux

Prérequis sur le poste d'audit : GNU Bash 4.3 ou plus, coreutils et awk ; `python3` pour les tests
seulement. Sur les cibles SSH : Bash 3.2 ou plus, coreutils et tar.

```bash
# Assistant : listes à choix et à cocher (whiptail ou dialog s'ils sont installés, menus texte sinon)
./Linux/hsf-linux-audit.sh -I

# Collecte SSH, profil Privilégié (sudo sans mot de passe interactif sur les cibles)
./Linux/hsf-linux-audit.sh -p privileged -m ~/missions/M-2026-014/mission.conf -f hotes.txt -u auditeur --sudo

# Réévaluation hors ligne
./Linux/hsf-linux-audit.sh -s <dossier d'exécution>/snapshot -r ANSSI

# Vérification du journal
./Linux/hsf-linux-audit.sh --verify-log <dossier d'exécution>/journal.jsonl
```

Les autres options utiles sont `-e` (fichier de dérogations), `-o` (dossier de sortie), `--role`,
`--quick` et `--no-html`. L'aide complète s'affiche avec `./Linux/hsf-linux-audit.sh -h`.

En collecte distante, le script s'envoie lui-même sur l'entrée standard de `ssh` et récupère une archive
tar de l'instantané : rien n'est copié ni installé sur la cible. L'archive doit ne contenir que des fichiers
ordinaires à la racine ; sinon elle est refusée. `ssh` tourne avec `BatchMode=yes` : l'authentification se
fait par clé et les clés d'hôte des cibles doivent déjà figurer dans `known_hosts`.

`--sudo` appelle `sudo -n bash`. La règle sudoers du compte d'audit doit donc autoriser `bash` sans mot de
passe et sans `requiretty` (option activée par défaut sur certaines anciennes RHEL), ce qui revient à lui
donner root sans mot de passe : voir [Sécurité de l'exécution](#7-lecture-seule-et-sécurité-de-lexécution).
Sans `--sudo`, la collecte distante tourne avec les droits du compte SSH, et les contrôles qui exigent root
passent en NotEvaluated.

## 2. Choisir ce qu'on évalue

### Assistant interactif

`-Interactive` (Windows) ou `-I` (Linux) pose les questions une à une, sous forme de listes : action, profil
et fiche de mission, cibles, référentiels, catégories, sévérité minimale, règles une par une si on le
souhaite, dérogations et dossier de sortie. Il affiche ensuite un récapitulatif et la commande équivalente,
qu'on peut lancer, enregistrer comme sélection, ou abandonner.

L'assistant ne fait que renseigner les paramètres. Les contrôles préalables s'appliquent ensuite comme pour
une ligne de commande, et la commande équivalente est écrite dans le journal (`WizardCommand`). Sous Linux,
il refuse de démarrer sans terminal.

### Sélection en ligne de commande ou par fichier

| Windows | Linux | Effet |
|---|---|---|
| `-Category LAPS,ADMIN` | `--category SSH,ACC` | Catégories évaluées (toutes par défaut) |
| `-MinimumSeverity High` | `--min-severity high` | Sévérité minimale des règles des catégories retenues |
| `-RuleId LSA-001,SMB-*` | `--rule KRN-002,SSH-*` | Règles ajoutées, quelle que soit leur sévérité |
| `-ExcludeRuleId ADM-004` | `--exclude-rule SSH-011` | Règles exclues |
| `-Referential ANSSI,CIS` | `-r ANSSI,CIS` | Référentiels retenus pour le statut |
| `-SelectionPath sel.psd1` | `--selection sel.conf` | Sélection enregistrée ; les options explicites la complètent |
| `-SaveSelectionPath sel.psd1` | `--save-selection sel.conf` | Enregistre la sélection retenue |

Les identifiants courts sont acceptés (`LSA-001` pour `HSF-W-LSA-001`), ainsi que les motifs avec `*`. Des
modèles commentés se trouvent dans `Windows/Config/Selection.Example.psd1` et
`Linux/config/selection.example.conf` ; ce dernier est lu comme une donnée et n'est jamais exécuté.

Catégories Windows : LAPS, ADMIN (administrateurs locaux et droits de connexion), SMB, LSA (protection LSA
et identifiants), NTLM, KRB (Kerberos), LDAP, VBS (VBS, HVCI, Credential Guard), NET, RDP, WINRM, UAC,
LOG, AUDIT (stratégie d'audit avancée), DEF (Defender et ASR), SYS (support de l'OS, correctifs, BitLocker,
pare-feu…).
Catégories Linux : SSH, ACC (comptes et mots de passe), SUDO, KRN (noyau), NET, FS (systèmes de fichiers),
SVC (services), LOG (journalisation et auditd), MAC (SELinux, AppArmor), BOOT, UPD (mises à jour et
dépôts), INT (intégrité), CRY (politique cryptographique).

La sélection restreint l'évaluation, pas la collecte : l'instantané reste complet et se réévalue hors
ligne avec une autre sélection. Une sélection partielle est signalée dans le rapport et dans
`results.json` (`Run.Selection`), et le score, la couverture et les indices ne portent alors que sur elle.
Une sélection invalide est refusée avant toute sortie, avec un code HSF.CONF.

## 3. Profils, fiche de mission et rôle

| | Standard | Privilégié |
|---|---|---|
| Exécution | Locale, sans droits d'administration | Administrateur ou root local, ou collecte WinRM/SSH |
| Fiche de mission | Facultative | Obligatoire, avec la référence de l'autorisation écrite du client |
| Contrôles non accessibles | NotEvaluated, avec la cause | NotEvaluated si la collecte n'est pas élevée (pas de root, pas de `--sudo`), avec la cause |
| Dossier de sortie par défaut, Windows | `%LOCALAPPDATA%\HostSecFramework\…` | `%ProgramData%\HostSecFramework\…` (ACL restreinte) |

Sous Linux, le dossier de sortie par défaut dépend du compte et non du profil :
`/var/lib/hostsecframework/…` pour root, `~/.local/share/hostsecframework/…` sinon, toujours en mode 700.
Un profil Standard lancé en administrateur ou en root fonctionne, avec un avertissement de moindre
privilège dans le rapport.

### Fiche de mission

Les modèles sont `Windows/Config/Mission.Example.psd1` et `Linux/config/mission.example.conf`. On les copie
hors du dossier du framework avant de les remplir : client, référence de mission, bon de commande, dates,
profil autorisé, référence d'autorisation, périmètre (motifs d'hôtes), référentiels retenus, niveau ANSSI
visé, niveaux CIS, âge maximal des correctifs et postes d'administration approuvés (PAW, Privileged Access
Workstation).

La fiche Windows décrit en plus le tiering (tier par motif d'hôte, principaux Tier 0 supplémentaires) et
les administrateurs locaux autorisés pour chaque tier. La fiche Linux indique le rôle par défaut
(`HOST_ROLE` : `auto`, `server` ou `workstation`), les hôtes à traiter comme postes (`WORKSTATION_HOSTS`) et
ceux où le routage IP est légitime (`ROUTER_HOSTS`). Elle est lue comme une donnée et n'est jamais exécutée.

### Principaux refus

Tout refus affiche son code et sa cause. Ceux qu'un opérateur rencontre le plus souvent :

| Code | Refus |
|---|---|
| HSF.CORE.001 | Profil Privilégié sans fiche de mission |
| HSF.CORE.002 | Collecte distante (WinRM/SSH) en profil Standard |
| HSF.CORE.003 | Exécution hors de la période de mission |
| HSF.CORE.004 / 005 | Profil demandé supérieur au profil autorisé, ou sans référence d'autorisation |
| HSF.CORE.006 / 007 | Poste d'exécution hors des PAW de la mission : refusé si `PawEnforcement` / `PAW_ENFORCEMENT` vaut `Block`, sinon acquittement journalisé obligatoire (`-AcknowledgeUntrustedHost` / `--ack-untrusted-host`) |

Pendant l'exécution, un hôte hors du périmètre (HSF.CORE.008) ou un instantané modifié après la collecte
(HSF.SNAP.002) est écarté et signalé, et les autres continuent.

### Poste ou serveur

L'outil évalue chaque machine selon son rôle.

Sous Windows, le rôle se lit dans le système : poste, serveur membre ou contrôleur de domaine. Chaque règle
et chaque référence indique les rôles qu'elle vise ; une règle qui ne vise pas le rôle de la machine donne
NotApplicable, avec la raison. La valeur attendue peut aussi changer : Credential Guard doit tourner sur un
poste ou un serveur membre, et rester désactivé sur un contrôleur de domaine.

Sous Linux, le rôle se décide dans cet ordre :

1. l'option `--role server` ou `--role workstation`, ou la réponse donnée au lancement ;
2. la fiche de mission (`WORKSTATION_HOSTS`, puis `HOST_ROLE`) ;
3. la détection : une machine où un gestionnaire de session graphique est installé (gdm, lightdm, sddm…)
   est un poste, les autres sont des serveurs.

La question n'est posée qu'en lancement local dans un terminal, sans option ni fiche de mission, avec le
rôle détecté comme réponse par défaut. Le rôle retenu et son origine figurent dans `results.json`
(`Host.Role`, `Host.RoleOrigin`). Sous Linux, le rôle choisit le niveau des recommandations CIS dont le
benchmark distingue les deux profils : une recommandation de niveau 1 pour un serveur peut être de niveau 2
pour un poste.

## 4. Comment les référentiels restent séparés

Chaque règle HSF porte une ou plusieurs références, décrites par ces champs :

| Champ | Contenu |
|---|---|
| Source | ANSSI, Microsoft, CIS (Windows) ; ANSSI, CIS, STIG (Linux) |
| Doc, Version | Document précis et sa version (voir les tableaux plus bas) |
| Id, Title | Identifiant dans le document (R29, 2.3.8.2, RHEL-09-255045…) |
| Nature | Recommandation, AvisEditeur (baselines Microsoft), BonnePratique, ExigenceReglementaire |
| Precision | Exacte quand le document fixe ce paramètre et cette valeur. Thematique quand il traite le sujet sans fixer le paramètre : la valeur retenue est alors une interprétation HSF, signalée comme telle |
| Expected, Level | Valeur attendue par ce référentiel et niveau (CIS L1, L2 ou NG pour Next Generation ; ANSSI de Minimal à Élevé ; rôle) |
| Verdict | `Compliant`, `NonCompliant` ou `NotApplicable` (avec la raison), un par référentiel |

Les référentiels divergent sur plusieurs paramètres, et l'outil montre l'écart au lieu de trancher.
Quelques cas tirés des tests :

- Taille du journal Sécurité Windows sur un serveur : 1 048 576 Ko pour l'ANSSI (PB-090), 196 608 Ko pour
  Microsoft et le CIS.
- `kernel.kptr_restrict = 1` : l'ANSSI attend 2, la STIG accepte 1.
- `faillock deny = 5` : conforme à la STIG, en écart avec le CIS Ubuntu qui attend 4 au plus.
- `ClientAliveInterval 900` : conforme au CIS, en écart avec la STIG qui attend 600 au plus.

Le statut global d'un constat vaut `NonCompliant` si au moins un référentiel retenu est en écart, et
`Compliant` si tous les référentiels retenus et applicables sont satisfaits. Quand aucun référentiel retenu
ne couvre le point pour ce rôle et ce niveau, la cible HSF s'applique (nature BonnePratique) ; à défaut, le
constat est `NotApplicable`. Les verdicts des référentiels non retenus restent lisibles dans `results.json`
et dans le CSV.

### Windows

| Référentiel | Documents | Rôles |
|---|---|---|
| ANSSI | PA-099 v1.0 (2023-10-02, administration sécurisée AD) ; PB-090 v1.0 (2022-01-28, journalisation) ; BP-039 (2017, VBS) ; Les Essentiels v1.0 (2025-10-03 : serveur membre, autonome, contrôleur de domaine) | Selon le document |
| Microsoft Security Baseline | Windows Server 2025 (2602, membre et DC) ; Windows 11 25H2 | Serveur membre / DC / poste |
| CIS | Windows Server 2025 Benchmark v1.0.0 ; Windows 11 Enterprise Benchmark v4.0.0 | MS / DC / poste, L1, L2, NG |

Cinq contrôles demandent plus qu'une lecture de registre :

- LAPS : l'outil vérifie que le compte est géré, par Windows LAPS ou par l'ancien LAPS. L'ancien LAPS,
  que Microsoft considère comme obsolète, compte comme un écart (règle `HSF-W-LAPS-002`). L'outil contrôle
  aussi le chiffrement dans AD, la longueur, la complexité et la durée de vie, sans lire aucun mot de passe.
- Administrateurs locaux : l'outil signale les groupes larges (Tout le monde, Utilisateurs authentifiés,
  Utilisateurs du domaine…), les principaux Tier 0 présents sur un hôte Tier 1 ou 2 et les comptes
  nominatifs ajoutés directement. Il compare les membres à la liste autorisée de la fiche et vérifie
  `LocalAccountTokenFilterPolicy`, le refus de connexion réseau et RDP aux comptes locaux, et le compte
  Invité.
- Signature SMB : la signature doit être exigée côté serveur et côté client. L'état effectif est lu par
  `Get-SmbServerConfiguration`, avec repli sur le registre. SMBv1, les accès invités non sécurisés et le
  dialecte minimal sont aussi contrôlés.
- Protection LSA : `RunAsPPL` est vérifié avec l'événement Wininit 12, qui prouve que la protection est
  chargée. S'y ajoutent WDigest, NTLMv2 seul, LM, les sessions NTLM et la règle ASR de Defender pour LSASS.
- Credential Guard : il doit être actif et en cours d'exécution hors contrôleur de domaine. Sur un
  contrôleur de domaine, l'ANSSI (Les Essentiels), Microsoft et le CIS l'attendent inactif, et la règle juge
  ce cas conforme.

### Linux

| Référentiel | Documents | Distributions |
|---|---|---|
| ANSSI | BP-028 v2.0 (2022-10-03), niveaux Minimal, Intermédiaire, Renforcé, Élevé | Toutes |
| CIS | Ubuntu 24.04 v1.0.0, Ubuntu 22.04 v2.0.0, Debian 12 v1.1.0, Debian 13 v1.0.0, RHEL 8 v4.0.0, RHEL 9 v2.0.0, RHEL 10 v1.0.1 | Numérotation propre à chaque benchmark |
| DISA STIG | RHEL 8 V2R9, RHEL 9 V2R10, Ubuntu 22.04 V2R8, Ubuntu 24.04 V1R6, SLES 15 V2R9 | Identifiants propres à chaque STIG |

La Microsoft Security Baseline n'a pas d'équivalent Linux ; la DISA STIG tient lieu de référence publiée
hors éditeur. Une distribution sans benchmark ou sans STIG (Debian n'a pas de STIG, par exemple) reçoit
`NotApplicable` pour ce référentiel : l'outil n'emprunte jamais la valeur d'une autre distribution.

Les deux catalogues contiennent les dates de fin de support, par build et édition sous Windows (LTSC
compris) et par version de distribution sous Linux. La règle « système d'exploitation supporté » s'appuie
dessus.

## 5. Statuts, score et dérogations

| Statut | Sens |
|---|---|
| `Compliant` | Conforme à tous les référentiels retenus applicables |
| `NonCompliant` | En écart pour au moins un référentiel retenu |
| `NotApplicable` | Ne s'applique pas à ce rôle, cette distribution ou ce niveau (la raison est donnée) |
| `NotEvaluated` | Donnée non collectée ou incomplète ; la cause est toujours indiquée (droits, outil absent, recherche interrompue…) |
| `Exception` | Écart couvert par une dérogation valide et non expirée |

Chaque écart pèse selon sa sévérité : Critical 40, High 15, Medium 5, Low 1, Info 0. Le score d'une
catégorie vaut la somme de ses écarts, plafonnée à 100, et le score d'un hôte est le maximum de ses
catégories : plus il est haut, plus le risque est grand. La couverture est le rapport entre contrôles
évalués et contrôles applicables. L'indice de conformité d'un hôte vaut conformes / (conformes + écarts) :
les dérogations, les contrôles non évalués et les contrôles non applicables n'y entrent pas.

Pour déclarer des dérogations, on copie `Windows/Config/Exceptions.Example.psd1` ou
`Linux/config/exceptions.example.conf` hors du dossier du framework, puis on passe le fichier par
`-ExceptionsPath` / `-e` ou par la fiche de mission. Sous Linux, on écrit une dérogation par ligne au format
`RuleId|Scope|Justification|Owner|ApprovedBy|Created|Expires|Ticket` ; les modèles détaillent chaque champ.
Le périmètre, la justification, le propriétaire, l'approbateur et les dates sont obligatoires, et la durée
ne dépasse pas 12 mois. Une dérogation invalide est rejetée et listée dans le rapport ; une dérogation
expirée redevient un écart. Sur une règle Critical, elle est toujours refusée : l'écart et ses 40 points
restent.

## 6. Sorties

Chaque exécution écrit dans `<racine>/<Client>/<Mission>/<RunId>/` :

| Fichier | Contenu |
|---|---|
| `snapshot/` | Instantané brut de chaque hôte, avec `manifest.json` / `manifest.sha256` (empreintes vérifiées à la réévaluation) |
| `results.json` | Résultats complets au schéma commun `Schemas/hsf-results.schema.json` |
| `findings.csv` | Une ligne par constat. Référence, valeur attendue et verdict de chaque référentiel ont leurs propres colonnes. Séparateur `;`, UTF-8 avec BOM pour une ouverture directe dans Excel |
| `remediation-plan.json` | Opérations proposées (paramètre de GPO sous Windows, action de gestion de configuration sous Linux) avec risques et références, au statut « Proposée (non appliquée) » |
| `report.html` | Rapport autonome sans script : synthèse, indices par référentiel, scores par catégorie, constats de chaque hôte avec le verdict de chaque référentiel, méthode et sources |
| `journal.jsonl` | Journal chaîné : chaque ligne porte l'empreinte SHA-256 de la précédente |

L'outil ne lit ni mot de passe, ni condensat, ni clé de récupération BitLocker. Il relève l'état des
comptes sans lire le contenu de `/etc/shadow`, et la présence d'un mot de passe GRUB sans lire ce mot de
passe.

## 7. Lecture seule et sécurité de l'exécution

Sous Windows, l'outil lit le registre en vue 64 bits et interroge ADSI, WMI/CIM et les cmdlets `Get-*`. Il
n'écrit sur la cible que deux fichiers temporaires (`secedit /export` et `auditpol /backup`), prévus pour
être supprimés aussitôt. Un test Pester analyse l'arbre syntaxique (AST) du collecteur pour vérifier qu'il
n'appelle que des commandes d'une liste autorisée.

Sous Linux, l'outil lit des fichiers et lance des commandes d'interrogation (`sysctl -n`, `sshd -T`,
`modprobe -n`, `systemctl is-*`, `auditctl -s/-l`…). Il ne rafraîchit jamais le cache des paquets : les
mises à jour en attente sont calculées sur le cache existant. Les tests vérifient que le collecteur ne
contient aucune commande d'écriture.

La remédiation reste à la charge de l'équipe : par GPO en domaine, par la gestion de configuration sous
Linux, d'abord sur un pilote.

Deux points demandent de la prudence :

- La règle sudoers qu'exige `--sudo` donne root sans mot de passe au compte d'audit. Réservez-la à un
  compte dédié dont la clé n'est acceptée que depuis le poste d'audit, limitez-la à la durée de la mission
  et retirez-la ensuite.
- Le journal chaîné et le manifeste `HSF.sha256` détectent une modification accidentelle ou partielle. Ils
  ne prouvent rien contre une réécriture complète : le manifeste vit dans le paquet et un écart n'est qu'un
  avertissement. Pour qu'un journal serve de preuve, notez sa dernière empreinte hors du poste d'audit,
  par exemple dans le ticket de la mission.

## 8. Pourquoi HostSecFramework

HardeningKitty compare une machine Windows à une seule liste de constats à la fois, et il sait aussi
appliquer des paramètres. OpenSCAP, avec le contenu ComplianceAsCode, évalue un profil par exécution et
doit être installé sur chaque cible, y compris en collecte par `oscap-ssh`. HostSecFramework reprend leurs
données comme source de valeurs et d'identifiants, avec ces différences :

- ANSSI, Microsoft, CIS et STIG s'affichent côte à côte pour un même paramètre, avec un indice par
  référentiel.
- Rien n'est installé sur les cibles : PowerShell et WinRM sous Windows, Bash et SSH sous Linux.
- Sous Windows, certains contrôles vont au-delà des listes de registre : LAPS effectivement géré, membres
  réels des groupes Administrateurs et Utilisateurs du Bureau à distance, tiering, état d'exécution de VBS,
  HVCI et Credential Guard, chargement effectif de la protection LSA, BitLocker, pare-feu, âge des
  correctifs, fin de support.
- L'exécution est encadrée par une fiche de mission (profils, période, périmètre, postes approuvés) et
  tracée dans un journal chaîné.
- L'outil ne modifie jamais les hôtes.

## 9. Limites connues

- L'outil Windows n'a pas encore été validé sur une machine réelle (voir l'état de validation en tête).
- Sous Windows, les identifiants CIS et les valeurs Microsoft sont ceux des benchmarks WS2025 v1.0.0 et
  Windows 11 v4.0.0, et des baselines WS2025 et Windows 11 25H2. Un Windows Server 2019 ou 2022, ou un
  Windows 10, est comparé à ces versions et non aux documents de sa propre version.
- Un paramètre absent d'une build donne `NotApplicable` avec la raison. C'est le cas du dialecte SMB minimal,
  apparu en build 26100.
- Sous Linux, seules les familles Debian, RHEL et SUSE sont reconnues. Sans systemd, les contrôles de
  services passent en `NotEvaluated`.
- La recherche des répertoires inscriptibles par tous est limitée à 120 s par point de montage, et
  `--quick` la saute. Une recherche interrompue qui n'a rien trouvé donne `NotEvaluated`.
- Les références ANSSI de niveau Renforcé ou Élevé ne sont retenues que si la fiche de mission vise ce
  niveau.
- Les cibles HSF, comme l'âge maximal des correctifs, sont des propositions et non des valeurs officielles.
  Elles se règlent dans la fiche de mission.

## 10. Développement

### Tests

```bash
bash Linux/tests/run-tests.sh
```

```powershell
Invoke-Pester -Path .\Windows\Tests -Output Detailed
```

La suite Linux couvre le catalogue, la lecture seule, l'évaluation hors ligne de trois instantanés (RHEL 9,
Debian 12 sans droits, passerelle Ubuntu), les dérogations, un journal et un instantané altérés, les
garde-fous, une collecte SSH simulée avec une archive hostile, la sélection des contrôles, le rôle de l'hôte
et l'assistant en menus texte. La suite Pester vise Windows PowerShell 5.1 et PowerShell 7 ; elle couvre
aussi la sélection et l'assistant, avec des réponses simulées par un `Mock Read-Host`.

Les instantanés de test sont fictifs (`Windows/Tests/Fixtures`, `Linux/tests/fixtures`) et se régénèrent
avec `Tools/gen_*_fixtures.py`.

### Catalogues

Les catalogues `Windows/Rules/HSF.Windows.Rules.psd1` et `Linux/rules/hsf-linux-rules.sh` sont produits par
`Tools/gen_windows_catalog.py` et `Tools/gen_linux_catalog.py`, à partir de trois sources :

- les valeurs Microsoft et CIS pour Windows, relevées dans les listes de constats de
  [HardeningKitty](https://github.com/scipag/HardeningKitty) (licence MIT) ;
- les identifiants CIS et STIG pour Linux et les numéros ANSSI-BP-028, relevés dans les fichiers de
  contrôles de [ComplianceAsCode](https://github.com/ComplianceAsCode/content) (licence BSD-3) ;
- les références ANSSI pour Windows, saisies à partir des guides et qualifiées Exacte ou Thematique.

```bash
python3 -I Tools/gen_windows_catalog.py <clone HardeningKitty>/lists Windows/Rules/HSF.Windows.Rules.psd1
python3 -I Tools/gen_linux_catalog.py  <clone ComplianceAsCode> Linux/rules/hsf-linux-rules.sh
```

Les catalogues ne reprennent des recommandations CIS que le numéro, le niveau et le titre court, en
application des conditions d'utilisation du CIS. Le texte des benchmarks n'y figure pas.

### Manifeste d'intégrité

Les deux outils comparent leurs fichiers à `HSF.sha256`, à la racine du dépôt, et signalent tout écart
dans le rapport. Après toute modification d'un fichier déjà listé, on régénère le manifeste depuis la
racine :

```bash
sha256sum $(awk '{print $2}' HSF.sha256) > HSF.sha256.new && mv HSF.sha256.new HSF.sha256
```

Un nouveau fichier du paquet doit être ajouté à la main à la liste avant de relancer cette commande.

## Licence et données tierces

HostSecFramework est distribué sous licence MIT (voir [LICENSE](LICENSE)). Les données reprises de
HardeningKitty et de ComplianceAsCode, et leurs mentions de licence, sont décrites dans [NOTICE](NOTICE).
