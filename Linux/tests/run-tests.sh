#!/usr/bin/env bash
# Tests d'Ataraxie (Linux). Évaluent hors ligne trois instantanés de test, puis vérifient
# les garde-fous, le journal chaîné, l'intégrité des instantanés et le chemin de collecte SSH
# (simulé par un faux ssh local). Exigent Bash 4.3, coreutils GNU et python3 (lecture du JSON).
# Lancement : bash Linux/tests/run-tests.sh
set -o pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
AUDIT="$ROOT/hsf-linux-audit.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/hsf-tests.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0

ok() { PASS=$((PASS + 1)); printf '  [OK] %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf '  [ÉCHEC] %s\n' "$1"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else ko "$name"; fi; }
jq_py() { python3 -c "import json,sys; d=json.load(open('$1')); $2"; }
finding() {
    # finding résultats hôte règle champ → valeur
    python3 - "$1" "$2" "$3" "$4" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for h in d['Hosts']:
    if h['Host']['Name'] == sys.argv[2]:
        for f in h['Findings']:
            if f['RuleId'] == sys.argv[3]:
                v = f
                for k in sys.argv[4].split('.'):
                    if isinstance(v, list):
                        v = [x for x in v if x.get('Source') == k]
                        v = v[0] if v else {}
                    else:
                        v = (v or {}).get(k, '')
                print(v if v is not None else '')
EOF
}
expect() { local name=$1 got=$2 want=$3; if [ "$got" = "$want" ]; then ok "$name"; else ko "$name (obtenu « $got », attendu « $want »)"; fi; }

command -v python3 >/dev/null || { echo "python3 requis pour lire les résultats JSON"; exit 2; }

echo "== Syntaxe et catalogue"
check "syntaxe du script" bash -n "$AUDIT"
check "syntaxe du catalogue" bash -n "$ROOT/rules/hsf-linux-rules.sh"
NRULES=$(grep -c '^hsf_rule ' "$ROOT/rules/hsf-linux-rules.sh"); n=$NRULES
[ "$n" -ge 80 ] && ok "catalogue : $n règles" || ko "catalogue : $n règles"
dups=$(grep '^hsf_rule ' "$ROOT/rules/hsf-linux-rules.sh" | awk '{print $2}' | sort | uniq -d)
[ -z "$dups" ] && ok "identifiants uniques" || ko "identifiants en double : $dups"
types=$(grep '^hsf_rule ' "$ROOT/rules/hsf-linux-rules.sh" | awk -F"' '" '{print $8}' | awk '{print $1}' | sort -u)
missing=''
for t in $types; do grep -qE "^[[:space:]]+(${t}|[a-z_|]*\\|${t}|${t}\\|[a-z_|]*)\\)" "$AUDIT" || missing+=" $t"; done
[ -z "$missing" ] && ok "chaque type de contrôle est implémenté" || ko "types de contrôle non implémentés :$missing"

if python3 -I "$ROOT/../Tools/gen_ui_data.py" "$ROOT/.." "$WORK/hsf-data.js" >/dev/null 2>&1 && cmp -s "$WORK/hsf-data.js" "$ROOT/../ui/hsf-data.js"; then
    ok "données de l'interface graphique à jour (Tools/gen_ui_data.py)"
else
    ko "données de l'interface graphique périmées : relancer python3 -I Tools/gen_ui_data.py"
fi

echo "== Lecture seule du collecteur"
body=$(awk '/^hsf_collect\(\) \{/,/^\}/' "$AUDIT")
bad=$(printf '%s\n' "$body" | grep -nE 'sed -i|chmod |chown |sysctl -w|systemctl (start|stop|restart|enable|disable|mask)|(apt-get|apt|dnf|yum|zypper) (install|remove|update|upgrade|refresh|makecache)|(^|[[:space:];|&(])modprobe +[^-[:space:];]|auditctl -[aADwWeRf]|setenforce|ufw (enable|disable|allow|deny)|firewall-cmd --(add|remove|set)|usermod|(^|[[:space:];|&(])(passwd|chpasswd|useradd|userdel) |> */etc/' )
removes=$(printf '%s\n' "$body" | grep -E '(^|[^a-z_])rm ' | grep -vE 'rm -f "\$C_DIR/sshd_T.txt"')
[ -z "$bad" ] && [ -z "$removes" ] && ok "aucune commande d'écriture dans hsf_collect" || ko "commandes suspectes : $bad $removes"
check "modprobe utilisé uniquement en simulation (-n)" bash -c "! printf '%s\n' \"\$1\" | grep -E 'modprobe' | grep -v 'modprobe -n' | grep -v 'c_have modprobe' | grep -q ." _ "$body"

echo "== Évaluation hors ligne"
# Dérogations datées par rapport au jour du test (@J-30@ = il y a 30 jours), pour qu'elles ne périment pas.
EXC="$WORK/exceptions.test.conf"; cp "$HERE/exceptions.test.conf" "$EXC"
for tok in $(grep -o '@J[+-][0-9]*@' "$EXC" | sort -u); do
    n=${tok//@/}; n=${n#J}; sed -i "s/$tok/$(date -d "$n days" +%Y-%m-%d)/g" "$EXC"
done
OUT="$WORK/run"
"$AUDIT" -s "$HERE/fixtures" -m "$HERE/mission.test.conf" -e "$EXC" -o "$OUT" >/dev/null 2>&1
R="$OUT/results.json"
check "results.json valide" python3 -c "import json; json.load(open('$R'))"
check "remediation-plan.json valide" python3 -c "import json; json.load(open('$OUT/remediation-plan.json'))"
expect "trois hôtes évalués" "$(jq_py "$R" "print(d['Summary']['Hosts'])")" 3
expect "clé de distribution RHEL" "$(jq_py "$R" "print([h['Host']['DistroKey'] for h in d['Hosts'] if h['Host']['Name']=='rhel9-web01'][0])")" rhel9
expect "PermitRootLogin yes en écart" "$(finding "$R" rhel9-web01 HSF-L-SSH-001 Status)" NonCompliant
expect "numérotation CIS propre à RHEL 9" "$(finding "$R" rhel9-web01 HSF-L-SSH-001 Referentials.CIS.Id)" 5.1.20
expect "numérotation STIG propre à RHEL 9" "$(finding "$R" rhel9-web01 HSF-L-SSH-001 Referentials.STIG.Id)" RHEL-09-255045
expect "UID 0 caché : écart Critical de 40 points" "$(finding "$R" rhel9-web01 HSF-L-ACC-001 Points)" 40
expect "dérogation refusée sur une règle Critical" "$(finding "$R" rhel9-web01 HSF-L-ACC-001 Exception.State)" "Refusée : règle Critique, dérogation non admise"
expect "dérogation valide appliquée" "$(finding "$R" rhel9-web01 HSF-L-SUDO-003 Status)" Exception
expect "dérogation expirée ignorée" "$(finding "$R" rhel9-web01 HSF-L-UPD-001 Exception.State)" "Expirée"
expect "dérogation de plus de 12 mois rejetée" "$(jq_py "$R" "print(len([x for x in d['Exceptions']['Rejected'] if x['RuleId']=='HSF-L-ACC-006']))")" 1
expect "kptr_restrict = 1 : ANSSI en écart" "$(finding "$R" rhel9-web01 HSF-L-KRN-002 Referentials.ANSSI.Verdict)" NonCompliant
expect "kptr_restrict = 1 : STIG conforme" "$(finding "$R" rhel9-web01 HSF-L-KRN-002 Referentials.STIG.Verdict)" Compliant
expect "faillock deny = 5 : CIS Ubuntu (4) en écart" "$(finding "$R" gw-edge01 HSF-L-ACC-007 Referentials.CIS.Verdict)" NonCompliant
expect "délai SSH 900 s : CIS Ubuntu conforme" "$(finding "$R" gw-edge01 HSF-L-SSH-008 Referentials.CIS.Verdict)" Compliant
expect "délai SSH 900 s : STIG en écart" "$(finding "$R" gw-edge01 HSF-L-SSH-008 Referentials.STIG.Verdict)" NonCompliant
expect "minlen 14 : CIS conforme" "$(finding "$R" deb12-db01 HSF-L-ACC-006 Referentials.CIS.Verdict)" Compliant
expect "minlen 14 : ANSSI en écart" "$(finding "$R" deb12-db01 HSF-L-ACC-006 Referentials.ANSSI.Verdict)" NonCompliant
expect "SELinux enforcing conforme sur RHEL" "$(finding "$R" rhel9-web01 HSF-L-MAC-001 Status)" Compliant
expect "règle SELinux non applicable sur Debian" "$(finding "$R" deb12-db01 HSF-L-MAC-001 Status)" NotApplicable
v=$(finding "$R" gw-edge01 HSF-L-MAC-002 Referentials.ANSSI.Verdict)
[[ $v == Compliant || $v == NonCompliant ]] && ok "audit au maximum : ANSSI R45 (niveau Renforcé) évaluée" || ko "audit au maximum : ANSSI R45 évaluée (obtenu « $v »)"
expect "routage légitime sur une passerelle déclarée" "$(finding "$R" gw-edge01 HSF-L-NET-001 Status)" NotApplicable
expect "profil Standard : /etc/shadow non évalué" "$(finding "$R" deb12-db01 HSF-L-ACC-002 Status)" NotEvaluated
expect "cause du non-évalué indiquée" "$(finding "$R" deb12-db01 HSF-L-SUDO-001 Cause)" "Nécessite le profil Privilégié (/etc/sudoers)"
expect "dépôt APT trusted=yes en écart" "$(finding "$R" deb12-db01 HSF-L-UPD-002 Status)" NonCompliant
expect "règle sans référentiel : cible Ataraxie" "$(finding "$R" deb12-db01 HSF-L-SSH-006 Basis)" "Cible Ataraxie"
expect "seuil de la mission appliqué (90 jours sans mise à jour)" "$(finding "$R" deb12-db01 HSF-L-UPD-004 Status)" NonCompliant
check "score plafonné à 100" python3 -c "import json; d=json.load(open('$R')); assert all(h['Scores']['Host']<=100 for h in d['Hosts'])"
check "indices par référentiel distincts" python3 -c "import json; d=json.load(open('$R')); h=[x for x in d['Hosts'] if x['Host']['Name']=='rhel9-web01'][0]; assert set(h['ByReferential'])=={'ANSSI','CIS','STIG'}"
check "CSV : 24 colonnes sur chaque ligne" python3 -c "import csv; r=list(csv.reader(open('$OUT/findings.csv',encoding='utf-8-sig'),delimiter=';')); assert len(r)>100 and {len(x) for x in r}=={24}"
check "plan de remédiation jamais appliqué" python3 -c "import json; p=json.load(open('$OUT/remediation-plan.json')); assert p['Operations'] and all(o['Status']=='Proposée (non appliquée)' for o in p['Operations'])"
check "rapport HTML produit" test -s "$OUT/report.html"
check "rapport rangé par famille (section Accès SSH)" grep -q '<summary>Accès SSH <small>(SSH : ' "$OUT/report.html"
check "matrice de score : une ligne par famille, cohérente avec les indices" python3 -c "
import json; d=json.load(open('$R'))
for h in d['Hosts']:
    m=h['Matrix']; assert m and len({r['Category'] for r in m})==len(m)
    assert max(r['Risk'] for r in m)==h['Scores']['Host'] and sum(r['NonCompliant'] for r in m)==h['Counts']['NonCompliant']
    for src,b in h['ByReferential'].items():
        assert sum(r['Referentials'][src]['Compliant'] for r in m)==b['Compliant'] and sum(r['Referentials'][src]['NonCompliant'] for r in m)==b['NonCompliant']"
check "matrice de score dans le rapport HTML" grep -q '<h3>Matrice de score</h3>' "$OUT/report.html"
if python3 -c "import jsonschema" 2>/dev/null; then
    check "results.json conforme au schéma commun" python3 -c "import json,jsonschema; jsonschema.Draft202012Validator(json.load(open('$ROOT/../Schemas/hsf-results.schema.json'))).validate(json.load(open('$R')))"
else
    printf '  [IGNORÉ] schéma commun : module python3 jsonschema absent\n'
fi

echo "== Journal chaîné"
check "journal intègre" "$AUDIT" --verify-log "$OUT/journal.jsonl"
sed '2s/"Level":"[A-Za-z]*"/"Level":"Debug"/' "$OUT/journal.jsonl" > "$WORK/journal-altere.jsonl"
check "ligne modifiée détectée" bash -c "! '$AUDIT' --verify-log '$WORK/journal-altere.jsonl'"
sed '3d' "$OUT/journal.jsonl" > "$WORK/journal-tronque.jsonl"
check "ligne supprimée détectée" bash -c "! '$AUDIT' --verify-log '$WORK/journal-tronque.jsonl'"

echo "== Intégrité des instantanés"
cp -r "$HERE/fixtures" "$WORK/snap"
sed -i 's/^permitrootlogin\tyes/permitrootlogin\tno/' "$WORK/snap/rhel9-web01/sshd.tsv"
"$AUDIT" -s "$WORK/snap" -m "$HERE/mission.test.conf" -o "$WORK/run2" --no-html >/dev/null 2>&1
expect "instantané modifié refusé" "$(jq_py "$WORK/run2/results.json" "print(len([f for f in d['Failures'] if 'HSF.SNAP.002' in f['Error']]))")" 1
expect "autres instantanés évalués" "$(jq_py "$WORK/run2/results.json" "print(d['Summary']['Hosts'])")" 2

echo "== Garde-fous des profils"
out=$("$AUDIT" -p privileged -s "$HERE/fixtures" -o "$WORK/p1" 2>&1); [[ $out == *HSF.CORE.001* ]] && ok "profil privilégié sans mission refusé" || ko "profil privilégié sans mission refusé"
out=$("$AUDIT" -H srv-x -o "$WORK/p2" 2>&1); [[ $out == *HSF.CORE.002* ]] && ok "collecte SSH en profil standard refusée" || ko "collecte SSH en profil standard refusée"
sed 's/^END_DATE=.*/END_DATE="2026-01-02"/' "$HERE/mission.test.conf" > "$WORK/m-expiree.conf"
out=$("$AUDIT" -s "$HERE/fixtures" -m "$WORK/m-expiree.conf" -o "$WORK/p3" 2>&1); [[ $out == *HSF.CORE.003* ]] && ok "mission expirée refusée" || ko "mission expirée refusée"
sed 's/^AUTHORIZATION_PRIVILEGED=.*/AUTHORIZATION_PRIVILEGED=""/' "$HERE/mission.test.conf" > "$WORK/m-sans-aut.conf"
out=$("$AUDIT" -p privileged -s "$HERE/fixtures" -m "$WORK/m-sans-aut.conf" -o "$WORK/p4" 2>&1); [[ $out == *HSF.CORE.005* ]] && ok "profil privilégié sans autorisation refusé" || ko "profil privilégié sans autorisation refusé"
out=$("$AUDIT" -p privileged -H srv-x -m "$HERE/mission.test.conf" -o "$WORK/p5" 2>&1); [[ $out == *HSF.CORE.007* ]] && ok "poste non approuvé refusé sans acquittement" || ko "poste non approuvé refusé sans acquittement"

echo "== Collecte SSH (faux ssh local)"
mkdir -p "$WORK/bin"
cat > "$WORK/bin/ssh" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o|-i|-p|-l) shift 2 ;; -*) shift ;; *) break ;; esac; done
shift
exec bash -c "$*"
EOF
chmod +x "$WORK/bin/ssh"
PATH="$WORK/bin:$PATH" "$AUDIT" -p privileged -m "$HERE/mission.test.conf" -H "srv-a,hors-perimetre" --ack-untrusted-host --quick -o "$WORK/remote" >/dev/null 2>&1
expect "hôte du périmètre collecté par SSH" "$(jq_py "$WORK/remote/results.json" "print(d['Summary']['Hosts'])")" 1
expect "hôte hors périmètre refusé" "$(jq_py "$WORK/remote/results.json" "print(len([f for f in d['Failures'] if 'HSF.CORE.008' in f['Error']]))")" 1
check "instantané distant complet" test -s "$WORK/remote/snapshot/srv-a/facts.tsv"
cat > "$WORK/bin/ssh" <<'EOF'
#!/usr/bin/env bash
# Hôte hostile : renvoie une archive contenant un chemin hors du dossier de destination.
d=$(mktemp -d); mkdir -p "$d/x"; echo pirate > "$d/x/evil"; tar -C "$d/x" -cf - --transform 's,^,../,' evil; rm -rf "$d"
EOF
PATH="$WORK/bin:$PATH" "$AUDIT" -p privileged -m "$HERE/mission.test.conf" -H "srv-hostile" --ack-untrusted-host -o "$WORK/hostile" >/dev/null 2>&1
expect "archive hostile refusée" "$(jq_py "$WORK/hostile/results.json" "print(len([f for f in d['Failures'] if 'refusée' in f['Error']]))")" 1
check "aucun fichier écrit hors du dossier de l'instantané" test ! -e "$WORK/hostile/evil"

echo "== Sélection des contrôles"
SEL="$WORK/sel"
"$AUDIT" -s "$HERE/fixtures" -m "$HERE/mission.test.conf" --category ssh,acc --min-severity high --rule krn-002 --exclude-rule SSH-001 -r anssi --save-selection "$WORK/selection.conf" -o "$SEL" >/dev/null 2>&1
SR="$SEL/results.json"
expect "règles retenues (catégories, sévérité, ajout, exclusion)" "$(jq_py "$SR" "print(sorted(f['RuleId'] for f in d['Hosts'][0]['Findings']))")" "['HSF-L-ACC-001', 'HSF-L-ACC-002', 'HSF-L-KRN-002', 'HSF-L-SSH-002']"
expect "sélection décrite dans les résultats" "$(jq_py "$SR" "s=d['Run']['Selection']; print(s['Partial'], s['SelectedRules'], s['CatalogRules'], s['MinimumSeverity'])")" "True 4 $NRULES High"
expect "référentiel retenu par l'option" "$(jq_py "$SR" "print(d['Mission']['Referentials'])")" "['ANSSI']"
expect "avertissement de sélection partielle" "$(jq_py "$SR" "print(len([w for w in d['Warnings'] if w.startswith('Sélection partielle : 4 règles sur $NRULES')]))")" 1
expect "couverture calculée sur la sélection" "$(jq_py "$SR" "h=d['Hosts'][0]; print(sum(h['Counts'].values()))")" 4
check "sélection affichée dans le rapport HTML" grep -q "Sélection partielle</b> : 4 règles sur $NRULES" "$SEL/report.html"
check "sélection enregistrée" grep -q '^CATEGORIES="SSH,ACC"$' "$WORK/selection.conf"
"$AUDIT" -s "$HERE/fixtures" --selection "$WORK/selection.conf" --min-severity critical -o "$WORK/sel2" --no-html >/dev/null 2>&1
expect "sélection réutilisée et complétée par une option" "$(jq_py "$WORK/sel2/results.json" "print(sorted(f['RuleId'] for f in d['Hosts'][0]['Findings']), d['Run']['Selection']['Origin'])")" "['HSF-L-ACC-001', 'HSF-L-KRN-002'] Fichier de sélection selection.conf et options"
expect "sans sélection : catalogue complet" "$(jq_py "$R" "s=d['Run']['Selection']; print(s['Partial'], s['SelectedRules'], s['Origin'])")" "False $NRULES Catalogue complet"
for spec in "HSF.CONF.032|--category FOO" "HSF.CONF.033|--rule XYZ-999" "HSF.CONF.034|--min-severity urgent" "HSF.CONF.035|-r ANSSI,MS" "HSF.CONF.036|--category SSH --exclude-rule SSH-*"; do
    code=${spec%%|*}; read -r -a args <<< "${spec#*|}"
    out=$("$AUDIT" -s "$HERE/fixtures" -o "$WORK/bad" "${args[@]}" 2>&1)
    [[ $out == *"$code"* ]] && [ ! -e "$WORK/bad" ] && ok "sélection invalide refusée avant toute sortie ($code)" || ko "sélection invalide refusée ($code)"
done
printf 'FOO="1"\n' > "$WORK/sel-bad.conf"
out=$("$AUDIT" -s "$HERE/fixtures" --selection "$WORK/sel-bad.conf" -o "$WORK/bad" 2>&1); [[ $out == *HSF.CONF.031* ]] && ok "clé inconnue refusée dans un fichier de sélection" || ko "clé inconnue refusée dans un fichier de sélection"
# Un motif de périmètre n'est jamais remplacé par des noms de fichiers du dossier courant.
mkdir -p "$WORK/cwd" && touch "$WORK/cwd/srv-fichier"
cat > "$WORK/bin/ssh" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o|-i|-p|-l) shift 2 ;; -*) shift ;; *) break ;; esac; done
shift
exec bash -c "$*"
EOF
(cd "$WORK/cwd" && PATH="$WORK/bin:$PATH" "$AUDIT" -p privileged -m "$HERE/mission.test.conf" -H srv-a --ack-untrusted-host --quick --category SSH -o "$WORK/glob" >/dev/null 2>&1)
expect "motif de périmètre non développé par le shell" "$(jq_py "$WORK/glob/results.json" "print(d['Summary']['Hosts'], len(d['Failures']))")" "1 0"

echo "== Rôle de l'hôte (poste ou serveur)"
role() { jq_py "$1" "h=[x for x in d['Hosts'] if x['Host']['Name']=='$2'][0]['Host']; print(h['Role'], '|', h.get('RoleOrigin',''))"; }
# Copie d'un instantané de test avec le fait « graphical » ajouté et le manifeste recalculé.
mkdir -p "$WORK/gui"; cp -r "$HERE/fixtures/gw-edge01" "$WORK/gui/"
printf 'graphical\t1\ngraphical_source\tgdm3\n' >> "$WORK/gui/gw-edge01/facts.tsv"
(cd "$WORK/gui/gw-edge01" && sha256sum $(awk '{print $2}' manifest.sha256) > manifest.sha256.new && mv manifest.sha256.new manifest.sha256)
"$AUDIT" -s "$HERE/fixtures" -o "$WORK/role-none" >/dev/null 2>&1
expect "sans fiche ni détection : serveur par défaut" "$(role "$WORK/role-none/results.json" gw-edge01)" "server | Par défaut : instantané sans information sur l'environnement graphique"
"$AUDIT" -s "$WORK/gui" -o "$WORK/role-gui" >/dev/null 2>&1
expect "environnement graphique détecté : poste" "$(role "$WORK/role-gui/results.json" gw-edge01)" "workstation | Détection : environnement graphique (gdm3)"
"$AUDIT" -s "$WORK/gui" --role server -o "$WORK/role-forced" >/dev/null 2>&1
expect "--role server l'emporte sur la détection" "$(role "$WORK/role-forced/results.json" gw-edge01)" "server | Option --role"
expect "serveur : référence CIS L1 évaluée" "$(finding "$WORK/role-forced/results.json" gw-edge01 HSF-L-FS-008 Referentials.CIS.Verdict)" Compliant
"$AUDIT" -s "$WORK/gui" -m "$HERE/mission.test.conf" -o "$WORK/role-mission" >/dev/null 2>&1
expect "HOST_ROLE de la fiche l'emporte sur la détection" "$(role "$WORK/role-mission/results.json" gw-edge01)" "server | Fiche de mission (HOST_ROLE)"
out=$("$AUDIT" -s "$WORK/gui" --role routeur -o "$WORK/role-bad" 2>&1)
[[ $out == *HSF.CONF.019* ]] && ok "--role invalide refusé (HSF.CONF.019)" || ko "--role invalide refusé (HSF.CONF.019)"
"$AUDIT" --collect-only --quick -o "$WORK/role-collect" < /dev/null >/dev/null 2>&1
check "collecte : fait graphical relevé" bash -c "grep -qE '^graphical	[01]$' '$WORK'/role-collect/snapshot/*/facts.tsv"
if command -v script >/dev/null 2>&1; then
    printf '1\n' | timeout 300 script -qec "$AUDIT --quick --no-html -o $WORK/role-ask" /dev/null > "$WORK/role-ask.out" 2>&1
    check "lancement local en terminal : rôle demandé" grep -q 'Rôle de cette machine' "$WORK/role-ask.out"
    expect "réponse « poste » retenue" "$(jq_py "$WORK/role-ask/results.json" "print(d['Hosts'][0]['Host']['Role'], '|', d['Hosts'][0]['Host']['RoleOrigin'])" 2>/dev/null)" "workstation | Déclaré par l'opérateur"
else
    printf '  [IGNORÉ] question du rôle : commande script (util-linux) absente\n'
fi

echo "== Protection SSH contre les tentatives répétées (fail2ban, sshguard, CrowdSec)"
expect "aucun outil actif : écart jugé sur la cible Ataraxie" "$(finding "$R" gw-edge01 HSF-L-SSH-017 Status) $(finding "$R" gw-edge01 HSF-L-SSH-017 Basis)" "NonCompliant Cible Ataraxie"
mkdir -p "$WORK/guard"; cp -r "$HERE/fixtures/gw-edge01" "$HERE/fixtures/deb12-db01" "$WORK/guard/"
printf 'fail2ban\tenabled\tactive\n' >> "$WORK/guard/gw-edge01/services.tsv"
printf 'absent\n' > "$WORK/guard/deb12-db01/sshd_state.txt"
for h in gw-edge01 deb12-db01; do (cd "$WORK/guard/$h" && sha256sum $(awk '{print $2}' manifest.sha256) > m.new && mv m.new manifest.sha256); done
"$AUDIT" -s "$WORK/guard" -o "$WORK/guard-run" >/dev/null 2>&1
expect "fail2ban actif : conforme" "$(finding "$WORK/guard-run/results.json" gw-edge01 HSF-L-SSH-017 Status)" Compliant
expect "sans serveur SSH : non applicable" "$(finding "$WORK/guard-run/results.json" deb12-db01 HSF-L-SSH-017 Status)" NotApplicable

expect "mises à jour automatiques absentes, écart" "$(finding "$R" deb12-db01 HSF-L-UPD-005 Status)" NonCompliant
expect "USBGuard absent, écart" "$(finding "$R" gw-edge01 HSF-L-FS-009 Status)" NonCompliant
mkdir -p "$WORK/upd"; cp -r "$HERE/fixtures/rhel9-web01" "$WORK/upd/"
printf 'dnf-automatic-install.timer\tenabled\tactive\n' >> "$WORK/upd/rhel9-web01/services.tsv"
(cd "$WORK/upd/rhel9-web01" && sha256sum $(awk '{print $2}' manifest.sha256) > m.new && mv m.new manifest.sha256)
"$AUDIT" -s "$WORK/upd" -o "$WORK/upd-run" >/dev/null 2>&1
expect "dnf-automatic actif, conforme" "$(finding "$WORK/upd-run/results.json" rhel9-web01 HSF-L-UPD-005 Status)" Compliant

echo "== Audit toujours au niveau maximal"
expect "fiche au niveau intermédiaire : audit quand même au maximum" "$(jq_py "$R" "m=d['Mission']; print(m['Level'], m['AnssiLevel'], m['CisLevel'])")" "maximal eleve 2"
printf 'LEVEL="essentiel"\nCATEGORIES="SSH"\n' > "$WORK/lvl-sel.conf"
"$AUDIT" -s "$HERE/fixtures" --selection "$WORK/lvl-sel.conf" -o "$WORK/lvl-sel" >/dev/null 2>&1
expect "niveau d'un fichier de sélection ignoré par l'audit" "$(jq_py "$WORK/lvl-sel/results.json" "print(d['Mission']['Level'], d['Run']['Selection']['Categories'])")" "maximal ['SSH']"
out=$("$AUDIT" -s "$HERE/fixtures" --level renforce -o "$WORK/lvl-bad" 2>&1)
[[ $out == *HSF.CONF.038* ]] && ok "--level refusé par l'audit (HSF.CONF.038)" || ko "--level refusé par l'audit (HSF.CONF.038)"

echo "== Recherche des répertoires inscriptibles coupée"
# Faux timeout qui simule une coupure (code 124) : la limite doit être consignée.
mkdir -p "$WORK/tobin"; printf '#!/bin/sh\nexit 124\n' > "$WORK/tobin/timeout"; chmod +x "$WORK/tobin/timeout"
PATH="$WORK/tobin:$PATH" "$AUDIT" --collect-only -o "$WORK/ww-collect" < /dev/null >/dev/null 2>&1
check "collecte : coupure à 120 s consignée" bash -c "grep -q '^ww_dirs	Recherche interrompue' '$WORK'/ww-collect/snapshot/*/errors.tsv"
mkdir -p "$WORK/ww"; cp -r "$HERE/fixtures/gw-edge01" "$WORK/ww/"
: > "$WORK/ww/gw-edge01/ww_dirs.txt"; printf 'ww_dirs\tRecherche interrompue après 120 s sur /\n' >> "$WORK/ww/gw-edge01/errors.tsv"
(cd "$WORK/ww/gw-edge01" && sha256sum $(awk '{print $2}' manifest.sha256) > m.new && mv m.new manifest.sha256)
"$AUDIT" -s "$WORK/ww" -o "$WORK/ww-run" >/dev/null 2>&1
expect "recherche coupée sans résultat : non évalué" "$(finding "$WORK/ww-run/results.json" gw-edge01 HSF-L-FS-005 Status)" NotEvaluated

echo "== Docker (instantané dérivé)"
DSNAP="$WORK/dsnap/deb-dock"; mkdir -p "$WORK/dsnap"; cp -r "$HERE/fixtures/deb12-db01" "$DSNAP"
printf 'present\t1\ngroup_members\talice\nsock_mode\t660\nsock_uid\t0\nunit_exec\tExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375\naccess\t1\nswarm\tinactive\n' > "$DSNAP/docker.tsv"
printf '{ "log-driver": "json-file", "icc": false }' > "$DSNAP/docker_daemon.txt"
printf '/web|false||bridge|/srv/www,\n/agent|true|root|host|/var/run/docker.sock,\n/app|false|1000:1000|bridge|\n' > "$DSNAP/docker_containers.tsv"
(cd "$DSNAP" && sha256sum -- *.tsv *.txt > manifest.new && mv manifest.new manifest.sha256)
"$AUDIT" -s "$WORK/dsnap" -o "$WORK/dock" --no-html >/dev/null 2>&1; DR="$WORK/dock/results.json"
got=""; for r in 001 002 003 004 005 006 007 008 009 010 011 012; do got+="$(finding "$DR" deb12-db01 "HSF-L-DCK-$r" Status | cut -c1-3) "; done
expect "Docker : verdict des 12 règles" "$got" "Com Non Non Non Non Non Com Non Non Non Non Non "
expect "Docker : conteneurs root repérés (sans USER, ou root)" "$(finding "$DR" deb12-db01 HSF-L-DCK-012 Observed)" "Conteneurs concernés : web, agent"
expect "Docker : API TCP sans TLS, Critical" "$(finding "$DR" deb12-db01 HSF-L-DCK-006 Points)" 40
expect "sans Docker : non applicable" "$(finding "$R" deb12-db01 HSF-L-DCK-001 Status)" NotApplicable

echo "== Durcissement (faux système, aucune modification réelle)"
HARDEN="$ROOT/hsf-linux-harden.sh"
HB="$WORK/hbin"; HROOT="$WORK/hroot"; HLOG="$WORK/hcalls.log"; mkdir -p "$HB" "$HROOT/etc/ssh" "$HROOT/etc/sysctl.d"; : > "$HLOG"
printf 'Include /etc/ssh/sshd_config.d/*.conf\n' > "$HROOT/etc/ssh/sshd_config"
printf 'vm.swappiness = 10\n' > "$HROOT/etc/sysctl.d/99-ataraxie.conf"
printf 'PASS_MAX_DAYS\t99999\nUID_MIN 1000\n' > "$HROOT/etc/login.defs"
printf 'root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n' > "$HROOT/etc/sudoers"
for c in sysctl systemctl sshd dnf apt-get zypper dpkg-query rpm usbguard visudo dockerd; do
    cat > "$HB/$c" <<EOS
#!/bin/sh
echo "$c \$*" >> "$HLOG"
case "$c \$1" in
    "sysctl -n") echo 1 ;; "systemctl is-enabled") echo disabled ;; "systemctl is-active") echo inactive ;;
    "sshd -t") exit \${FAKE_SSHD_RC:-0} ;; "visudo -cf") exit \${FAKE_VISUDO_RC:-0} ;;
    "dockerd --help") echo '  --validate' ;; "dockerd --validate") exit \${FAKE_DOCKERD_RC:-0} ;; "dpkg-query -W"|"rpm -q") exit 1 ;;
    "usbguard generate-policy") echo 'allow id 1d6b:0002' ;;
esac
exit 0
EOS
    chmod +x "$HB/$c"
done
check "confirmation : o, oui, y, yes acceptés, le reste refusé" bash -c "HSF_HARDEN_LIBRARY=1 . '$HARDEN' 2>/dev/null; for r in o O oui Oui OUI ' oui ' y Y yes YES; do harden_yes \"\$r\" || exit 1; done; for r in '' non n ouii ok; do harden_yes \"\$r\" && exit 1; done; exit 0"
hrun() { PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" "$@" < /dev/null 2>&1; }
out=$(hrun --level standard --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-prev")
check "aperçu : plan enregistré" bash -c "ls '$WORK'/h-prev/harden-plan-*.tsv"
check "aperçu : rapport HTML, corrections « prévues »" bash -c "grep -q 'Prévue' '$WORK'/h-prev/harden-report-*.html"
check "aperçu : rien d'écrit" bash -c "[ ! -e '$HROOT/etc/ssh/sshd_config.d/00-ataraxie.conf' ] && ! grep -q 'kptr' '$HROOT/etc/sysctl.d/99-ataraxie.conf'"
[[ $out != *installation* ]] && ok "standard : pas d'installation de logiciel" || ko "standard : pas d'installation de logiciel"
out=$(hrun --level essentiel --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-ess")
[[ $out == *SSH-001* && $out != *KRN-002* ]] && ok "essentiel : écarts High et Critical seulement" || ko "essentiel : écarts High et Critical seulement"
printf 'LEVEL="maximal"\nCATEGORIES="KRN"\n' > "$WORK/h-sel.conf"
out=$(hrun --selection "$WORK/h-sel.conf" --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-sel")
[[ $out == *KRN-002* && $out != *SSH-001* ]] && ok "fichier de l'interface : famille KRN seulement" || ko "fichier de l'interface : famille KRN seulement"
out=$(PATH="$HB:$PATH" "$HARDEN" --all --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-x" < /dev/null 2>&1)
[[ $out == *HSF.HARD.006* ]] && ok "--snapshot refusé hors tests (HSF.HARD.006)" || ko "--snapshot refusé hors tests (HSF.HARD.006)"
if [ "$(id -u)" = 0 ]; then
    hrun --all --apply --yes --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-app" > "$WORK/h-app.out"
    check "application : option SSH dans le fichier dédié" grep -qx 'permitrootlogin no' "$HROOT/etc/ssh/sshd_config.d/00-ataraxie.conf"
    check "application : valeur sysctl la plus exigeante (ANSSI 2, STIG 1)" bash -c "grep -qx 'kernel.kptr_restrict = 2' '$HROOT/etc/sysctl.d/99-ataraxie.conf' && grep -qx 'vm.swappiness = 10' '$HROOT/etc/sysctl.d/99-ataraxie.conf'"
    check "application : module interdit" grep -qx 'install usb-storage /bin/false' "$HROOT/etc/modprobe.d/ataraxie.conf"
    check "application : fail2ban installé et activé (maximal)" bash -c "grep -q 'dnf install -y fail2ban' '$HLOG' && grep -q 'systemctl enable --now fail2ban' '$HLOG'"
    check "application : USBGuard avec la liste des périphériques présents" grep -q 'allow id 1d6b:0002' "$HROOT/etc/usbguard/rules.conf"
    check "application : configuration SSH validée puis rechargée" bash -c "grep -q 'sshd -t' '$HLOG' && grep -q 'systemctl reload ssh' '$HLOG'"
    BK=$(ls -d "$WORK"/h-app/harden-backup-* | head -n1)
    check "application : journal chaîné valide" bash -c "'$AUDIT' --verify-log '$WORK'/h-app/harden-journal-*.jsonl"
    : > "$HLOG"; PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$BK" --yes < /dev/null > /dev/null 2>&1
    check "restauration : fichiers ajoutés retirés" bash -c "[ ! -e '$HROOT/etc/ssh/sshd_config.d/00-ataraxie.conf' ] && [ ! -e '$HROOT/etc/modprobe.d/ataraxie.conf' ] && [ ! -e '$HROOT/etc/usbguard/rules.conf' ]"
    check "restauration : fichier existant remis à l'identique" bash -c "[ \"\$(cat '$HROOT/etc/sysctl.d/99-ataraxie.conf')\" = 'vm.swappiness = 10' ]"
    check "restauration : valeur sysctl et logiciels d'avant" bash -c "grep -q 'sysctl -w kernel.kptr_restrict=1' '$HLOG' && grep -q 'dnf remove -y fail2ban' '$HLOG'"
    RPT=$(ls "$WORK"/h-app/harden-report-*.html | head -n1)
    check "rapport : corrections appliquées et retour arrière" bash -c "grep -q 'Appliquée' '$RPT' && grep -q -- '--restore' '$RPT'"
    check "rapport : liste à cocher des corrections manuelles" grep -q 'class="todo"' "$RPT"
    check "rapport : texte échappé (&lt;compte&gt;, Bash 5.2)" bash -c "grep -q 'passwd -l &lt;' '$RPT' && ! grep -q '&lt;lt;' '$RPT'"
    mkdir -p "$HROOT/boot/grub"; : > "$HROOT/boot/grub/grub.cfg"; chmod 444 "$HROOT/boot/grub/grub.cfg"
    : > "$HLOG"; hrun --level standard --apply --yes --snapshot "$HERE/fixtures/deb12-db01" -o "$WORK/h-deb" > "$WORK/h-deb.out"
    check "grub.cfg : droits 600" bash -c "[ \"\$(stat -c %a '$HROOT/boot/grub/grub.cfg')\" = 600 ]"
    check "login.defs : valeur remplacée, le reste gardé" bash -c "grep -qx 'PASS_MAX_DAYS 365' '$HROOT/etc/login.defs' && grep -qx 'UMASK 027' '$HROOT/etc/login.defs' && grep -q 'UID_MIN 1000' '$HROOT/etc/login.defs' && ! grep -q 99999 '$HROOT/etc/login.defs'"
    check "délai d'inactivité : shell et SSH" bash -c "grep -qx 'TMOUT=600' '$HROOT/etc/profile.d/ataraxie-tmout.sh' && grep -qx 'clientaliveinterval 900' '$HROOT/etc/ssh/sshd_config.d/00-ataraxie.conf' && grep -qx 'clientalivecountmax 1' '$HROOT/etc/ssh/sshd_config.d/00-ataraxie.conf'"
    check "core dumps interdits, Ctrl+Alt+Suppr masqué" bash -c "grep -qx '\* hard core 0' '$HROOT/etc/security/limits.d/ataraxie.conf' && grep -q 'systemctl mask ctrl-alt-del.target' '$HLOG'"
    : > "$HLOG"; PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$(ls -d "$WORK"/h-deb/harden-backup-* | head -n1)" --yes < /dev/null > /dev/null 2>&1
    check "restauration : login.defs d'origine, fichiers ajoutés retirés, démasqué" bash -c "[ \"\$(cat '$HROOT/etc/login.defs')\" = \"\$(printf 'PASS_MAX_DAYS\t99999\nUID_MIN 1000')\" ] && [ ! -e '$HROOT/etc/profile.d/ataraxie-tmout.sh' ] && [ ! -e '$HROOT/etc/security/limits.d/ataraxie.conf' ] && grep -q 'systemctl unmask ctrl-alt-del.target' '$HLOG' && [ \"\$(stat -c %a '$HROOT/boot/grub/grub.cfg')\" = 444 ]"
    # Instantané dérivé (journald volatil, sans rsyslog), manifeste recalculé : journaux rendus persistants.
    cp -r "$HERE/fixtures/deb12-db01" "$WORK/deb-vol"; printf 'journald_storage\tvolatile\nvar_log_journal\t0\nremote_forward\t0\n' > "$WORK/deb-vol/logs.tsv"; sed -i '/^rsyslog\t/d' "$WORK/deb-vol/services.tsv"
    (cd "$WORK/deb-vol" && sha256sum $(awk '{print $2}' manifest.sha256) > manifest.new && mv manifest.new manifest.sha256)
    : > "$HLOG"; hrun --level standard --apply --yes --snapshot "$WORK/deb-vol" -o "$WORK/h-vol" > /dev/null
    check "journaux persistants : journald Storage=persistent, service relancé" bash -c "grep -qx 'Storage=persistent' '$HROOT/etc/systemd/journald.conf.d/ataraxie.conf' && grep -q 'systemctl restart systemd-journald' '$HLOG'"
    PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$(ls -d "$WORK"/h-vol/harden-backup-* | head -n1)" --yes < /dev/null > /dev/null 2>&1
    check "journaux persistants : retour arrière" test ! -e "$HROOT/etc/systemd/journald.conf.d/ataraxie.conf"
    hrun --level standard --apply --yes --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-sudo" > /dev/null
    check "sudo : directives dans sudoers.d, droits 440" bash -c "grep -qx 'Defaults logfile=\"/var/log/sudo.log\"' '$HROOT/etc/sudoers.d/ataraxie' && [ \"\$(stat -c %a '$HROOT/etc/sudoers.d/ataraxie')\" = 440 ]"
    PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$(ls -d "$WORK"/h-sudo/harden-backup-* | head -n1)" --yes < /dev/null > /dev/null 2>&1
    FAKE_VISUDO_RC=1 hrun --level standard --apply --yes --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-badsudo" > "$WORK/h-badsudo.out"
    check "sudo refusé par visudo : fichier retiré aussitôt" bash -c "[ ! -e '$HROOT/etc/sudoers.d/ataraxie' ] && grep -q 'refusées par visudo' '$WORK/h-badsudo.out'"
    PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$(ls -d "$WORK"/h-badsudo/harden-backup-* | head -n1)" --yes < /dev/null > /dev/null 2>&1
    mkdir -p "$HROOT/etc/docker"; printf '{ "log-driver": "json-file", "icc": false }\n' > "$HROOT/etc/docker/daemon.json"
    : > "$HLOG"; hrun --level standard --apply --yes --snapshot "$DSNAP" -o "$WORK/h-dock" > "$WORK/h-dock.out"
    check "Docker : clés ajoutées à daemon.json, existant gardé" bash -c "jq -e '.\"live-restore\" == true and .\"no-new-privileges\" == true and .\"userland-proxy\" == false and .icc == false and .\"log-driver\" == \"json-file\"' '$HROOT/etc/docker/daemon.json' >/dev/null"
    check "Docker : rechargé (live-restore) puis redémarré" bash -c "grep -n 'systemctl reload docker' '$HLOG' | head -1 | cut -d: -f1 > '$WORK/l1'; grep -n 'systemctl restart docker' '$HLOG' | head -1 | cut -d: -f1 > '$WORK/l2'; [ -s '$WORK/l1' ] && [ \$(cat '$WORK/l1') -lt \$(cat '$WORK/l2') ]"
    PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$(ls -d "$WORK"/h-dock/harden-backup-* | head -n1)" --yes < /dev/null > /dev/null 2>&1
    check "Docker : retour arrière, daemon.json d'origine" grep -qx '{ "log-driver": "json-file", "icc": false }' "$HROOT/etc/docker/daemon.json"
    FAKE_DOCKERD_RC=1 hrun --level standard --apply --yes --snapshot "$DSNAP" -o "$WORK/h-dockbad" > /dev/null
    check "Docker : configuration refusée, daemon.json d'origine remis" bash -c "grep -qx '{ \"log-driver\": \"json-file\", \"icc\": false }' '$HROOT/etc/docker/daemon.json' && grep -q 'Non appliquée' '$WORK'/h-dockbad/harden-report-*.html"
    PATH="$HB:$PATH" HSF_HARDEN_ROOT="$HROOT" "$HARDEN" --restore "$(ls -d "$WORK"/h-dockbad/harden-backup-* | head -n1)" --yes < /dev/null > /dev/null 2>&1
    FAKE_SSHD_RC=1 hrun --level standard --apply --yes --snapshot "$HERE/fixtures/rhel9-web01" -o "$WORK/h-bad" > "$WORK/h-bad.out"
    check "SSH refusé par sshd -t : option retirée aussitôt" bash -c "[ ! -e '$HROOT/etc/ssh/sshd_config.d/00-ataraxie.conf' ] && grep -q 'refusée par sshd -t' '$WORK/h-bad.out'"
else
    printf '  [IGNORÉ] application et restauration : tests à lancer en root\n'
fi

echo "== Assistant interactif (menus texte, terminal simulé)"
out=$(setsid "$AUDIT" -I -o "$WORK/notty" < /dev/null 2>&1); sleep 1
[[ $out == *HSF.CORE.013* ]] && ok "assistant refusé sans terminal" || ko "assistant refusé sans terminal"
if command -v script >/dev/null 2>&1; then
    # Réponses envoyées ligne à ligne ; faux ssh (collecte locale) en tête du PATH pour le parcours SSH.
    wiz() { printf '%s\n' "$@" | PATH="$WORK/bin:$PATH" timeout 120 script -qec "$AUDIT -I --text-menu" /dev/null > "$WORK/wiz.out" 2>&1; }
    # Hors ligne : ANSSI et CIS, catégories SSH et SUDO, Medium et plus, SSH-001 décochée, sélection enregistrée.
    wiz 3 "$HERE/mission.test.conf" "$HERE/fixtures" 3 '' a 1,3 '' 3 o 1 '' '' "$WORK/wiz1" 2 "$WORK/wiz-sel.conf"
    W="$WORK/wiz1/results.json"
    expect "assistant : évaluation lancée" "$(jq_py "$W" "print(d['Summary']['Hosts'], d['Run']['Selection']['Origin'])")" "3 Assistant interactif"
    expect "assistant : référentiels cochés" "$(jq_py "$W" "print(d['Mission']['Referentials'])")" "['ANSSI', 'CIS']"
    expect "assistant : catégories, sévérité et règle décochée" "$(jq_py "$W" "s=d['Run']['Selection']; print(s['Categories'], s['MinimumSeverity'], s['ExcludeRules'], s['SelectedRules'])")" "['SSH', 'SUDO'] Medium ['HSF-L-SSH-001'] 13"
    check "assistant : commande équivalente affichée" grep -q -- '--category SSH,SUDO --exclude-rule HSF-L-SSH-001 --min-severity Medium' "$WORK/wiz.out"
    check "assistant : commande équivalente journalisée" grep -q '"WizardCommand":"[^"]*--min-severity Medium' "$WORK/wiz1/journal.jsonl"
    check "assistant : sélection enregistrée" grep -q '^MIN_SEVERITY="Medium"$' "$WORK/wiz-sel.conf"
    # Enregistrement sans lancement : aucune sortie produite.
    wiz 3 "$HERE/mission.test.conf" "$HERE/fixtures" '' '' '' n '' "$WORK/wiz2" 3 "$WORK/wiz-sel2.conf"
    check "assistant : sélection enregistrée sans lancer" bash -c "[ -s '$WORK/wiz-sel2.conf' ] && [ ! -e '$WORK/wiz2' ]"
    # Abandon à la première question.
    wiz q
    check "assistant : abandon sans aucune action" grep -q 'Assistant abandonné' "$WORK/wiz.out"
    # Profil privilégié par SSH : l'acquittement du poste non approuvé est demandé et journalisé.
    wiz 2 "$HERE/mission.test.conf" srv-a '' '' n o '' a 1 '' '' n '' n "$WORK/wiz3" 1
    expect "assistant SSH : profil privilégié, catégorie SSH" "$(jq_py "$WORK/wiz3/results.json" "print(d['Run']['ExecutionProfile'], d['Run']['Selection']['Categories'])" 2>/dev/null)" "Privileged ['SSH']"
    check "assistant SSH : acquittement journalisé" grep -q 'avec acquittement (assistant interactif)' "$WORK/wiz3/journal.jsonl"
    # Audit local : rôle demandé (poste), recherche des répertoires inscriptibles sautée.
    wiz 1 1 1 '' '' '' '' '' '' n "$WORK/wiz4" 1
    expect "assistant local : rôle « poste » retenu" "$(jq_py "$WORK/wiz4/results.json" "h=d['Hosts'][0]['Host']; print(h['Role'], '|', h['RoleOrigin'])" 2>/dev/null)" "workstation | Déclaré par l'opérateur"
    check "assistant local : --role dans la commande équivalente" grep -q -- '--role workstation' "$WORK/wiz.out"
    expect "assistant local : audit au maximum" "$(jq_py "$WORK/wiz4/results.json" "print(d['Mission']['Level'])" 2>/dev/null)" maximal
    # Refus de l'acquittement : arrêt.
    wiz 2 "$HERE/mission.test.conf" srv-a '' '' n n
    check "assistant SSH : refus de l'acquittement, arrêt" grep -q 'Assistant abandonné' "$WORK/wiz.out"
else
    printf '  [IGNORÉ] assistant : commande script (util-linux) absente\n'
fi

echo
echo "Résultat : $PASS réussis, $FAIL échoués."
[ "$FAIL" -eq 0 ]
