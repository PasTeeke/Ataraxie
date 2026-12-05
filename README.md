# HostSecFramework 0.2.0

HostSecFramework audite en lecture seule le durcissement des hôtes. Il se compose de deux outils conçus de
la même façon :

| Outil | Cible | Référentiels comparés |
|---|---|---|
| `Windows/Invoke-HSFWindowsAudit.ps1` | Serveurs membres, contrôleurs de domaine, postes Windows | ANSSI, Microsoft Security Baseline, CIS |
| `Linux/hsf-linux-audit.sh` | Debian/Ubuntu, RHEL et dérivées (Rocky, Alma, Oracle), SUSE | ANSSI-BP-028, CIS, DISA STIG |

Les référentiels restent séparés. Chaque constat reçoit un verdict par référentiel, avec la référence exacte
(document, version, identifiant), la valeur que ce référentiel attend et son niveau. Le rapport calcule un
indice de conformité pour chaque référentiel, et aucun chiffre ne les agrège.

Les deux outils suivent les principes d'ADSecFramework. La collecte, l'analyse et l'action sont séparées.
Les profils Standard et Privilégié sont encadrés par une fiche de mission. Un contrôle non évalué n'est
jamais compté comme conforme. Les dérogations ont une échéance, le risque est noté par catégorie, le journal
JSONL est chaîné par SHA-256 et le plan de remédiation est proposé sans jamais être appliqué. Les résultats
suivent un format commun (`Schemas/hsf-results.schema.json`) que l'outillage d'ADSecFramework sait
consolider.

## 1. Démarrage rapide

### Lancement sans option

Lancé sans aucun paramètre, chaque outil audite la machine locale en profil Standard avec un jeu de normes
par défaut. Il n'a besoin ni de fiche de mission ni de choix préalable :

| | Windows | Linux |
|---|---|---|
| Référentiels retenus | ANSSI, Microsoft Security Baseline, CIS | ANSSI-BP-028, CIS, DISA STIG |
| Niveau ANSSI | Intermédiaire | Intermédiaire |
| Niveau CIS | L1 | L1 |
| Rôle | Détecté (serveur membre, contrôleur de domaine ou poste) | Demandé au lancement, détecté sinon (poste ou serveur) |
| Âge maximal des correctifs (cible HSF) | 45 jours | 45 jours |

```powershell
.\Windows\Invoke-HSFWindowsAudit.ps1
```

```bash
./Linux/hsf-linux-audit.sh
```

Ce mode lit la configuration et produit le rapport sans rien modifier. Le rapport signale qu'aucune fiche de
mission n'est rattachée. Pour viser un autre niveau ou d'autres référentiels, on passe par `-Referential` /
`-r` ou par une fiche de mission (section 3).

### Poste ou serveur

Un poste et un serveur ne se durcissent pas de la même façon, et l'outil évalue chaque machine selon son
rôle.

Sous Windows, le rôle se lit dans le système : poste, serveur membre ou contrôleur de domaine. Chaque règle
et chaque référence indique les rôles qu'elle vise ; une règle qui ne vise pas le rôle de la machine donne
NotApplicable, avec la raison. La valeur attendue peut aussi changer : Credential Guard doit tourner sur un
poste ou un serveur membre, et rester désactivé sur un contrôleur de domaine.

Sous Linux, le rôle se décide dans cet ordre :

1. l'option `--role server` ou `--role workstation`, ou la réponse donnée au lancement ;
2. la fiche de mission (`WORKSTATION_HOSTS`, puis `HOST_ROLE`) ;
3. la détection : une machine où un gestionnaire de session graphique est installé (gdm, lightdm, sddm…)
   est un poste, les autres sont des serveurs.

Lancé en local dans un terminal, sans option ni fiche de mission, l'outil demande le rôle et propose le rôle
détecté comme réponse par défaut. En collecte SSH, en réévaluation hors ligne ou sans terminal, il ne pose
pas de question et applique l'ordre ci-dessus. Le rôle retenu et son origine figurent dans `results.json`
(`Host.Role`, `Host.RoleOrigin`). Sous Linux, le rôle choisit le niveau des recommandations CIS dont le
benchmark distingue les deux profils : une recommandation de niveau 1 pour un serveur peut être de niveau 2
pour un poste.

### Windows (PowerShell 5.1 ou 7.2+)

```powershell
# Assistant : listes à choix et à cocher, récapitulatif et commande équivalente avant lancement
.\Windows\Invoke-HSFWindowsAudit.ps1 -Interactive

# Audit local, profil Standard (sans droits d'administration)
.\Windows\Invoke-HSFWindowsAudit.ps1

# Audit de serveurs par WinRM, profil Privilégié
.\Windows\Invoke-HSFWindowsAudit.ps1 -ExecutionProfile Privileged -MissionPath D:\Missions\M-2026-014\Mission.psd1 `
    -ComputerListPath .\serveurs.txt -Credential (Get-Credential)

# Réévaluation hors ligne d'instantanés déjà collectés (autres dérogations, autre référentiel retenu…)
.\Windows\Invoke-HSFWindowsAudit.ps1 -FromSnapshot D:\Audits\...\HSF-20261124-101500\snapshot -Referential ANSSI

# Vérification de la chaîne du journal
.\Windows\Invoke-HSFWindowsAudit.ps1 -VerifyLog D:\Audits\...\journal.jsonl
```

Les autres paramètres sont `-ExceptionsPath`, `-OutputPath`, `-CatalogPath`, `-CollectOnly`,
`-ThrottleLimit` (16 par défaut), `-AcknowledgeUntrustedHost` et `-NoHtml`. L'aide complète s'obtient avec
`Get-Help .\Windows\Invoke-HSFWindowsAudit.ps1 -Full`.

La collecte WinRM passe par `Invoke-Command`. Elle demande le profil Privilégié, un compte administrateur
local sur les cibles et le port WinRM ouvert depuis le poste d'audit. Rien n'est installé sur la cible.

### Linux

L'évaluateur demande GNU Bash 4.3 ou plus, coreutils et awk. `python3` ne sert qu'aux tests.

```bash
# Assistant : listes à choix et à cocher (whiptail ou dialog s'ils sont installés, menus texte sinon)
./Linux/hsf-linux-audit.sh -I

# Audit local, profil Standard
./Linux/hsf-linux-audit.sh

# Collecte SSH, profil Privilégié (sudo sans mot de passe interactif sur les cibles)
./Linux/hsf-linux-audit.sh -p privileged -m ~/missions/M-2026-014/mission.conf -f hotes.txt -u auditeur --sudo

# Réévaluation hors ligne
./Linux/hsf-linux-audit.sh -s /var/lib/hostsecframework/ClientA/M-2026-014/HSF-.../snapshot -r ANSSI

# Vérification du journal
./Linux/hsf-linux-audit.sh --verify-log journal.jsonl
```

L'aide complète s'affiche avec `./Linux/hsf-linux-audit.sh -h`. En collecte distante, le script s'envoie
lui-même sur l'entrée standard de `ssh` et récupère une archive tar de l'instantané, si bien que rien n'est
copié ni installé sur la cible. L'archive est contrôlée avant l'extraction : elle ne doit contenir que des
fichiers ordinaires à la racine, sinon elle est refusée.

`--sudo` appelle `sudo -n`. La règle sudoers du compte d'audit doit donc autoriser `bash` sans mot de passe
et sans `requiretty`, option activée par défaut sur certaines anciennes RHEL. Sans `--sudo`, la collecte
distante tourne avec les droits du compte SSH, et les contrôles qui exigent root passent en NotEvaluated.

## 2. Choisir ce qu'on évalue

### Assistant interactif

`-Interactive` (Windows) ou `-I` (Linux) pose les questions dans cet ordre, sous forme de listes :

1. L'action : auditer cette machine, auditer des hôtes distants (WinRM ou SSH), réévaluer des instantanés
   hors ligne, ou collecter seulement.
2. Le profil (Standard ou Privilégié) et la fiche de mission. En profil Privilégié, la fiche est redemandée
   tant qu'elle manque.
3. Les cibles : liste d'hôtes ou fichier, compte, `sudo` sous Linux. En mode hors ligne, le dossier
   d'instantanés.
4. Le poste d'exécution. S'il ne figure pas parmi les postes d'administration approuvés de la mission,
   l'assistant demande un acquittement explicite, journalisé comme tel. Un refus arrête tout.
5. Les référentiels retenus pour le statut, dans une liste à cocher où ceux de la mission sont déjà cochés.
6. Les catégories de contrôles, avec le nombre de règles de chacune.
7. La sévérité minimale : toutes, ou à partir de Low, Medium, High, ou Critical seulement.
8. Au besoin, les règles une par une, pour en décocher. Sous Windows, l'assistant propose une fenêtre
   `Out-GridView` (ou `Out-ConsoleGridView` sous PowerShell 7) quand elle est disponible.
9. Les dérogations et le dossier de sortie.
10. Un récapitulatif avec la commande équivalente. On peut alors lancer, enregistrer la sélection puis
    lancer, enregistrer la sélection sans lancer, ou abandonner.

Dans les listes à cocher en mode texte, on saisit des numéros séparés par des virgules ou des plages
(`1,3-5`) pour cocher ou décocher. `t` coche tout, `a` ne coche rien, Entrée valide et `q` abandonne. Sous
Linux, l'assistant utilise `whiptail` ou `dialog` quand ils sont installés (`--text-menu` force les menus
texte) et refuse de démarrer sans terminal (HSF.CORE.013).

L'assistant se contente de renseigner les paramètres. Les contrôles préalables (mission, période, profil
autorisé, autorisation, périmètre, poste d'exécution) s'appliquent ensuite comme pour une ligne de commande.
La commande équivalente est écrite dans le journal, champ `WizardCommand` de l'événement `Run.Start`.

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
`Linux/config/selection.example.conf`. Ce dernier est lu comme une donnée et n'est jamais exécuté.

Catégories Windows : LAPS, ADMIN, SMB, LSA, NTLM, KRB, LDAP, VBS, NET, RDP, WINRM, UAC, LOG, AUDIT, DEF, SYS.
Catégories Linux : SSH, ACC, SUDO, KRN, NET, FS, SVC, LOG, MAC, BOOT, UPD, INT, CRY.

La sélection restreint l'évaluation, pas la collecte. L'instantané reste complet, et on peut le réévaluer
hors ligne avec une autre sélection (`-FromSnapshot` ou `-s`).

Une sélection partielle est toujours signalée : un avertissement dans le rapport, une ligne « Contrôles
évalués » dans la synthèse et un objet `Run.Selection` dans `results.json` (origine, catégories, règles
ajoutées et exclues, sévérité, nombre de règles retenues sur le total). Le score, la couverture et les
indices ne portent alors que sur la sélection.

Une sélection invalide est refusée avant toute sortie, avec un code par cas : fichier introuvable
(HSF.CONF.030), clé inconnue (031), catégorie inconnue (032), règle introuvable (033), sévérité inconnue
(034), référentiel inconnu (035), sélection vide (036).

## 3. Profils d'exécution et fiche de mission

| | Standard | Privilégié |
|---|---|---|
| Exécution | Locale, sans droits d'administration | Administrateur ou root local, ou collecte WinRM/SSH |
| Fiche de mission | Facultative | Obligatoire, avec la référence de l'autorisation écrite du client |
| Contrôles non accessibles | NotEvaluated, avec la cause | Sans objet |
| Dossier de sortie par défaut | `%LOCALAPPDATA%\HostSecFramework\…` / `~/.local/share/hostsecframework/…` | `%ProgramData%\HostSecFramework\…` (ACL restreinte) / `/var/lib/hostsecframework/…` (mode 700) |

Avant toute opération, l'outil vérifie les conditions suivantes et refuse avec un code d'erreur :

| Code | Refus |
|---|---|
| HSF.CORE.001 | Profil Privilégié sans fiche de mission |
| HSF.CORE.002 | Collecte distante (WinRM/SSH) en profil Standard |
| HSF.CORE.003 | Exécution hors de la période de mission |
| HSF.CORE.004 | Profil demandé supérieur au profil autorisé |
| HSF.CORE.005 | Profil Privilégié sans référence d'autorisation |
| HSF.CORE.006 | Poste d'exécution non approuvé avec `PawEnforcement = Block` |
| HSF.CORE.007 | Poste non approuvé sans acquittement (`-AcknowledgeUntrustedHost` / `--ack-untrusted-host`, journalisé) |
| HSF.CORE.008 | Hôte hors du périmètre de la mission (refusé, les autres continuent) |
| HSF.CORE.013 | Assistant Linux lancé sans terminal |
| HSF.SNAP.002 | Instantané modifié après la collecte (empreinte du manifeste) |

Les modèles de fiche sont `Windows/Config/Mission.Example.psd1` et `Linux/config/mission.example.conf`. On
les copie hors du dossier du framework avant de les remplir : client, référence de mission, bon de commande,
dates, profil autorisé, référence d'autorisation, périmètre (motifs d'hôtes), référentiels retenus, niveau
ANSSI visé, niveaux CIS, seuils et postes d'administration approuvés.

La fiche Windows décrit en plus le tiering (tier par motif d'hôte, principaux Tier 0 supplémentaires) et
les administrateurs locaux autorisés pour chaque tier. La fiche Linux indique le rôle par défaut
(`auto`, `server` ou `workstation`), les hôtes à traiter comme postes et ceux où le routage IP est légitime. Elle est lue comme une donnée et
n'est jamais exécutée.

## 4. Comment les référentiels restent séparés

Chaque règle HSF porte une ou plusieurs références, décrites par ces champs :

| Champ | Contenu |
|---|---|
| Source | ANSSI, Microsoft, CIS (Windows) ; ANSSI, CIS, STIG (Linux) |
| Doc, Version | Document précis et sa version (voir les tableaux plus bas) |
| Id, Title | Identifiant dans le document (R29, 2.3.8.2, RHEL-09-255045…) |
| Nature | Recommandation, AvisEditeur (baselines Microsoft), BonnePratique, ExigenceReglementaire |
| Precision | Exacte quand le document fixe ce paramètre et cette valeur. Thematique quand il traite le sujet sans fixer le paramètre : la valeur retenue est alors une interprétation HSF, signalée comme telle |
| Expected, Level | Valeur attendue par ce référentiel et niveau (CIS L1/L2/NG, ANSSI de Minimal à Élevé, rôle) |
| Verdict | Compliant, NonCompliant ou NotApplicable (avec la raison), un par référentiel |

Les référentiels divergent souvent, et l'outil montre l'écart au lieu de trancher. Quelques cas tirés des
tests :

- Taille du journal Sécurité Windows sur un serveur : 1 048 576 Ko pour l'ANSSI (PB-090), 196 608 Ko pour
  Microsoft et le CIS.
- `kernel.kptr_restrict = 1` : l'ANSSI attend 2, la STIG accepte 1.
- `faillock deny = 5` : conforme à la STIG, en écart avec le CIS Ubuntu qui attend 4 au plus.
- `ClientAliveInterval 900` : conforme au CIS, en écart avec la STIG qui attend 600 au plus.

Le statut global d'un constat se calcule ainsi. Il vaut NonCompliant si au moins un référentiel retenu par
la mission est en écart, et Compliant si tous les référentiels retenus et applicables sont satisfaits. Quand
aucun référentiel retenu ne couvre le point pour ce rôle et ce niveau, la « Cible HSF » s'applique (nature
BonnePratique), faute de quoi le constat est NotApplicable. Les verdicts des référentiels non retenus restent
lisibles dans `results.json` et dans le CSV.

### Windows

| Référentiel | Documents | Rôles |
|---|---|---|
| ANSSI | PA-099 v1.0 (2023-10-02, administration sécurisée AD) ; PB-090 v1.0 (2022-01-28, journalisation) ; BP-039 (2017, VBS) ; Les Essentiels v1.0 (2025-10-03 : serveur membre, autonome, contrôleur de domaine) | Selon le document |
| Microsoft Security Baseline | Windows Server 2025 (2602, membre et DC) ; Windows 11 25H2 | Serveur membre / DC / poste |
| CIS | Windows Server 2025 Benchmark v1.0.0 ; Windows 11 Enterprise Benchmark v4.0.0 | MS / DC / poste, L1, L2, NG |

Le catalogue compte 90 règles réparties en 16 catégories :

| Catégorie | Règles | Contenu |
|---|---|---|
| LAPS | 5 | |
| ADMIN | 10 | Administrateurs locaux et droits de connexion |
| SMB | 9 | |
| LSA | 7 | Protection LSA et identifiants |
| NTLM | 4 | |
| KRB | 1 | Kerberos |
| LDAP | 1 | Signature LDAP |
| VBS | 4 | VBS, HVCI et Credential Guard |
| NET | 4 | Résolution de noms et routage |
| RDP | 5 | |
| WINRM | 3 | |
| UAC | 3 | |
| LOG | 6 | Journaux |
| AUDIT | 18 | Stratégie d'audit avancée |
| DEF | 2 | Defender et ASR |
| SYS | 8 | Support de l'OS, correctifs, spouleur, BitLocker, pare-feu, exécution automatique, PowerShell v2 |

Cinq contrôles demandent plus qu'une lecture de registre :

- LAPS : le compte est-il géré (Windows LAPS ou LAPS historique) ? Windows LAPS est préféré à l'ancien
  LAPS, désormais obsolète. L'outil contrôle aussi le chiffrement dans AD, la longueur, la complexité et la
  durée de vie. Il ne lit aucun mot de passe.
- Administrateurs locaux : l'outil signale les groupes larges (Tout le monde, Utilisateurs authentifiés,
  Utilisateurs du domaine…), les principaux Tier 0 présents sur un hôte Tier 1 ou 2 et les comptes
  nominatifs ajoutés directement. Il compare les membres à la liste autorisée de la fiche et vérifie
  LocalAccountTokenFilterPolicy, le refus de connexion réseau et RDP aux comptes locaux, et le compte
  Invité.
- Signature SMB : la signature doit être exigée côté serveur et côté client. L'état effectif est lu par
  `Get-SmbServerConfiguration`, avec repli sur le registre. SMBv1, les accès invités non sécurisés et le
  dialecte minimal sont aussi contrôlés.
- Protection LSA : RunAsPPL est vérifié avec l'événement Wininit 12, qui prouve que la protection est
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

Microsoft Security Baseline n'a pas d'équivalent Linux ; la DISA STIG sert de base publiée par un tiers.
Une distribution sans benchmark ou sans STIG (Debian n'a pas de STIG, par exemple) reçoit NotApplicable pour
ce référentiel. L'outil n'emprunte jamais la valeur d'une autre distribution.

Le catalogue compte 87 règles réparties en 13 catégories :

| Catégorie | Règles | Contenu |
|---|---|---|
| SSH | 16 | |
| ACC | 10 | Comptes et mots de passe |
| SUDO | 6 | |
| KRN | 11 | Noyau |
| NET | 12 | Réseau et pare-feu |
| FS | 8 | Systèmes de fichiers |
| SVC | 6 | Services |
| LOG | 8 | Journalisation et auditd |
| MAC | 2 | SELinux et AppArmor |
| BOOT | 2 | Chargeur de démarrage |
| UPD | 4 | Mises à jour et dépôts |
| INT | 1 | Intégrité |
| CRY | 1 | Politique cryptographique |

Les deux catalogues contiennent les dates de fin de support, par build et édition sous Windows (LTSC
compris) et par version de distribution sous Linux. La règle « système d'exploitation supporté » s'appuie
dessus.

## 5. Statuts, score et dérogations

| Statut | Sens |
|---|---|
| Compliant | Conforme à tous les référentiels retenus applicables |
| NonCompliant | En écart pour au moins un référentiel retenu |
| NotApplicable | Ne s'applique pas à ce rôle, cette distribution ou ce niveau (la raison est donnée) |
| NotEvaluated | Donnée non collectée ; la cause est toujours indiquée (droits, outil absent, service non systemd…) |
| Exception | Écart couvert par une dérogation valide et non expirée |

Chaque écart pèse selon sa sévérité : Critical 40, High 15, Medium 5, Low 1, Info 0. Le score d'une
catégorie vaut la somme de ses écarts, plafonnée à 100, et le score d'un hôte est le maximum de ses
catégories. La couverture est le rapport entre contrôles évalués et contrôles applicables. L'indice de
conformité vaut conformes / (conformes + écarts), calculé globalement et pour chaque référentiel.

Les dérogations se déclarent dans `Exceptions.Example.psd1` ou `exceptions.example.conf`. Sous Linux, on en
écrit une par ligne au format `RuleId|Scope|Justification|Owner|ApprovedBy|Created|Expires|Ticket`. Le
périmètre, la justification, le propriétaire, l'approbateur et les dates sont obligatoires, et la durée ne
dépasse pas 12 mois. Une dérogation expirée redevient un écart. Sur une règle Critical, elle est toujours
refusée : l'écart et ses 40 points restent, et la dérogation est marquée comme refusée.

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

Aucune donnée secrète n'est collectée. L'outil ne lit ni mot de passe, ni condensat, ni clé de récupération
BitLocker. Il relève l'état des comptes sans lire le contenu de `/etc/shadow`, et la présence d'un mot de
passe GRUB sans lire ce mot de passe.

## 7. Lecture seule

Sous Windows, l'outil lit le registre en vue 64 bits et interroge ADSI, WMI/CIM et les cmdlets `Get-*`. Il
n'écrit sur la cible que deux fichiers temporaires (`secedit /export` et `auditpol /backup`), supprimés
aussitôt. Un test Pester analyse l'arbre syntaxique (AST) du collecteur pour vérifier qu'il n'appelle que
des commandes d'une liste autorisée.

Sous Linux, l'outil lit des fichiers et lance des commandes d'interrogation (`sysctl -n`, `sshd -T`,
`modprobe -n`, `systemctl is-*`, `auditctl -s/-l`…). Il ne rafraîchit jamais le cache des paquets : les
mises à jour en attente sont calculées sur le cache existant. Les tests vérifient que le collecteur ne
contient aucune commande d'écriture.

L'outil n'applique jamais la remédiation. En domaine, elle passe par GPO. Sous Linux, elle passe par la
gestion de configuration, d'abord sur un pilote.

## 8. Tests

Côté Linux :

```bash
bash Linux/tests/run-tests.sh
```

La suite compte 96 tests. Ils couvrent le catalogue, la lecture seule, l'évaluation hors ligne de trois
instantanés (RHEL 9, Debian 12 sans droits, passerelle Ubuntu), les dérogations, un journal et un instantané
altérés, les garde-fous, une collecte SSH simulée avec une archive hostile, la sélection des contrôles et
l'assistant en menus texte dans un terminal simulé (parcours hors ligne, SSH avec acquittement,
enregistrement seul, abandon).

Côté Windows, avec Pester 5, sous Windows PowerShell 5.1 et sous PowerShell 7 :

```powershell
Invoke-Pester -Path .\Windows\Tests -Output Detailed
```

Ces tests couvrent aussi la sélection et l'assistant, dont les réponses sont simulées par un
`Mock Read-Host`.

Les instantanés de test sont fictifs (`Windows/Tests/Fixtures`, `Linux/tests/fixtures`). On les régénère
avec `Tools/gen_*_fixtures.py`.

## 9. Catalogues et régénération

Les catalogues `Windows/Rules/HSF.Windows.Rules.psd1` et `Linux/rules/hsf-linux-rules.sh` sont produits par
`Tools/gen_windows_catalog.py` et `Tools/gen_linux_catalog.py`, à partir de trois sources :

- les valeurs Microsoft et CIS pour Windows, relevées dans les listes de constats de
  [HardeningKitty](https://github.com/scipag/HardeningKitty) (licence MIT) ;
- les identifiants CIS et STIG pour Linux et les numéros ANSSI-BP-028, relevés dans les fichiers de
  contrôles de [ComplianceAsCode](https://github.com/ComplianceAsCode/content) (licence BSD-3) ;
- les références ANSSI pour Windows, saisies à partir des guides et qualifiées Exacte ou Thématique.

```bash
python3 -I Tools/gen_windows_catalog.py <clone HardeningKitty>/lists Windows/Rules/HSF.Windows.Rules.psd1
python3 -I Tools/gen_linux_catalog.py  <clone ComplianceAsCode> Linux/rules/hsf-linux-rules.sh
```

La licence CIS limite ce que les catalogues reprennent : le numéro, le niveau et le titre court de chaque
recommandation. Le texte des benchmarks n'y figure pas.

Après toute modification d'un fichier du paquet, il faut régénérer `HSF.sha256` en passant `sha256sum` sur
la liste des fichiers. Les deux outils comparent leurs fichiers à ce manifeste et signalent tout écart dans
le rapport.

## 10. Différences avec HardeningKitty

HardeningKitty compare une machine à une seule liste de constats à la fois, et il sait aussi appliquer des
paramètres. HostSecFramework reprend ses listes Microsoft et CIS comme source de valeurs, avec ces
différences :

- ANSSI, Microsoft et CIS s'affichent côte à côte pour un même paramètre, avec un indice par référentiel.
- Certains contrôles vont au-delà des listes de registre : LAPS effectivement géré, membres réels des
  groupes Administrateurs et Utilisateurs du Bureau à distance, tiering, état d'exécution de VBS, HVCI et
  Credential Guard, chargement effectif de la protection LSA, BitLocker, pare-feu, âge des correctifs, fin
  de support.
- L'exécution est encadrée (fiche de mission, profils, périmètre, journal chaîné), et la collecte à distance
  passe par WinRM.
- L'outil n'applique jamais rien.

## 11. Limites connues

- L'outil Windows n'a pas encore été validé sur une machine réelle. Les tests Linux passent sur Ubuntu
  24.04 ; RHEL et SUSE n'ont été couverts que par des instantanés de test.
- Sous Windows, les identifiants CIS et les valeurs Microsoft sont ceux des benchmarks WS2025 v1.0.0 et
  Windows 11 v4.0.0, et des baselines WS2025 et Windows 11 25H2. Un Windows Server 2019 ou 2022, ou un
  Windows 10, est comparé à ces versions et non aux documents de sa propre version.
- Un paramètre absent d'une build donne NotApplicable avec la raison. C'est le cas du dialecte SMB minimal,
  apparu en build 26100.
- Sous Linux, seules les familles Debian, RHEL et SUSE sont reconnues. Sans systemd, les contrôles de
  services passent en NotEvaluated. La recherche des répertoires inscriptibles par tous est limitée à 120 s
  par hôte, et `--quick` la saute.
- Les références ANSSI de niveau Renforcé ou Élevé ne sont retenues que si la fiche de mission vise ce
  niveau.
- Les seuils « Cible HSF », comme l'âge maximal des correctifs, sont des propositions et non des valeurs
  officielles. Ils se règlent dans la fiche de mission.
