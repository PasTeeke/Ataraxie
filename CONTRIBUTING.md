# Contribuer à HostSecFramework

Ce document s'adresse à ceux qui modifient l'outil. Le fonctionnement et l'usage sont décrits dans le
[README](README.md).

## Principes à respecter

- Collecte, analyse et action séparées : l'évaluation ne lit que l'instantané et peut être rejouée hors
  ligne.
- Lecture seule : aucune modification de l'hôte audité, aucun secret collecté.
- Une donnée impossible à collecter donne `NotEvaluated` avec sa cause, jamais un faux « conforme ».
- Les référentiels restent distincts : chacun a son verdict par règle et son indice.
- La remédiation est proposée, jamais appliquée.

## Conventions

- PowerShell 5.1 et 7 : pas d'API propre à .NET Core ni de variable apparue avec PowerShell 6.
- Scripts Windows en UTF-8 avec BOM et fins de ligne CRLF ; scripts Linux en LF. Le fichier
  `.gitattributes` empêche Git de convertir les fins de ligne.
- Bash : évaluation en 4.3 ou plus, collecte sur la cible en 3.2 ou plus, coreutils GNU.
- Documentation et messages en français.

## Tests

```bash
bash Linux/tests/run-tests.sh
```

```powershell
Invoke-Pester -Path .\Windows\Tests -Output Detailed
```

La suite Linux exige Bash 4.3, coreutils et `python3` (lecture du JSON). Elle couvre le catalogue, la lecture
seule du collecteur, l'évaluation hors ligne de trois instantanés (RHEL 9, Debian 12 sans droits,
passerelle Ubuntu), les dérogations, un journal et un instantané altérés, les garde-fous des profils, une
collecte SSH simulée avec une archive hostile, la sélection des contrôles, les niveaux de sécurité, le rôle
de l'hôte et l'assistant en menus texte.

La suite Pester exige Pester 5.3 ou plus et doit passer sous Windows PowerShell 5.1 et sous PowerShell 7.
Elle évalue hors ligne les instantanés de test et tourne aussi sous Linux ou macOS.

Les instantanés de test sont fictifs (`Windows/Tests/Fixtures`, `Linux/tests/fixtures`) et se régénèrent
avec `Tools/gen_windows_fixtures.py` et `Tools/gen_linux_fixtures.py`.

## Catalogues de règles

Les catalogues `Windows/Rules/HSF.Windows.Rules.psd1` et `Linux/rules/hsf-linux-rules.sh` sont générés. Ne
les modifiez pas à la main : modifiez le générateur et relancez-le.

```bash
python3 -I Tools/gen_windows_catalog.py <clone HardeningKitty>/lists Windows/Rules/HSF.Windows.Rules.psd1
python3 -I Tools/gen_linux_catalog.py  <clone ComplianceAsCode> Linux/rules/hsf-linux-rules.sh
```

Sources :

- valeurs Microsoft et CIS pour Windows : listes de constats de
  [HardeningKitty](https://github.com/scipag/HardeningKitty) (licence MIT) ;
- identifiants CIS et STIG pour Linux et numéros ANSSI-BP-028 : fichiers de contrôles de
  [ComplianceAsCode](https://github.com/ComplianceAsCode/content) (licence BSD-3) ;
- références ANSSI pour Windows : saisies à partir des guides, qualifiées Exacte ou Thematique.

Des recommandations CIS, les catalogues ne reprennent que le numéro, le niveau et le titre court, en
application des conditions d'utilisation du CIS.

Le catalogue Windows dépasse la taille qu'accepte `Import-PowerShellDataFile` sous Windows PowerShell 5.1.
L'outil et les tests le lisent donc en langage restreint (`CheckRestrictedLanguage`) : le fichier ne doit
contenir que des valeurs littérales, sans commande ni variable autre que `$true`, `$false` et `$null`.

## Ajouts de durcissement (niveau Maximal)

Une règle qu'aucun référentiel n'exige mais qui renforce la machine (fail2ban, par exemple) peut être
marquée comme ajout. Elle n'est alors évaluée qu'au niveau Maximal ; aux autres niveaux, elle apparaît comme
non applicable avec la mention « évalué au niveau Maximal ».

- Linux : `extra=True` dans l'appel `R(...)` de `Tools/gen_linux_catalog.py` ; le générateur écrit
  `hsf_extra` sous la règle.
- Windows : clé `Extra = $true` dans la règle du catalogue (champ `Extra` du dictionnaire de la règle dans
  `Tools/gen_windows_catalog.py`).

Un ajout reste une vérification : l'outil propose la correction, il n'installe et ne modifie rien.

## Site de documentation

Le dossier `docs/` contient le site : `index.html` (la documentation, générée depuis `README.md`),
`composer.html` (l'interface graphique) et `hsf-data.js` (les règles, générées depuis les catalogues).
Après toute modification du README ou d'un catalogue :

```bash
python3 -I Tools/gen_docs.py
python3 -I Tools/gen_ui_data.py
```

Les tests Linux échouent si l'un de ces fichiers n'est pas à jour. Le site n'utilise aucune ressource
externe : il fonctionne hors ligne et s'héberge tel quel.

## Manifeste d'intégrité

Les deux outils comparent leurs fichiers à `HSF.sha256` et signalent tout écart dans le rapport. Après toute
modification d'un fichier déjà listé, régénérez le manifeste depuis la racine du dépôt :

```bash
sha256sum $(awk '{print $2}' HSF.sha256) > HSF.sha256.new && mv HSF.sha256.new HSF.sha256
sha256sum -c HSF.sha256
```

Un nouveau fichier du paquet doit être ajouté à la main à la liste avant de relancer la commande.
