#!/usr/bin/env bash
# Ataraxie - durcissement Linux : corrige les écarts de cette machine, avec retour arrière.
#
# Le script refait un audit de la machine (même moteur et même catalogue que hsf-linux-audit.sh), puis
# corrige les règles en écart qui entrent dans le niveau ou la sélection choisis. Sans --apply, rien n'est
# modifié : le plan est affiché et enregistré. Avec --apply, chaque fichier et chaque réglage touché est
# sauvegardé avant d'être changé ; --restore remet l'état d'avant.
#
# Corrigé automatiquement : paramètres noyau (sysctl), options SSH (dont le délai d'inactivité), modules noyau,
# services inutiles, Docker (daemon.json), login.defs, sudo, délai d'inactivité du shell, core dumps, Ctrl+Alt+Suppr et, au niveau
# Maximal, les logiciels de durcissement (fail2ban, mises à jour automatiques, USBGuard). Le reste figure au plan
# comme correction manuelle.

HARDEN_SELF="$(readlink -f "${BASH_SOURCE[0]}")"
HSF_AS_LIBRARY=1
# shellcheck source=hsf-linux-audit.sh
. "$(dirname "$HARDEN_SELF")/hsf-linux-audit.sh"

# Préfixe des chemins écrits et commandes système : remplaçables pour les tests (faux système de fichiers).
HR=${HSF_HARDEN_ROOT:-}
SYSCTL_F="$HR/etc/sysctl.d/99-ataraxie.conf"
SSHD_F="$HR/etc/ssh/sshd_config.d/00-ataraxie.conf"
SSHD_MAIN="$HR/etc/ssh/sshd_config"
MOD_F="$HR/etc/modprobe.d/ataraxie.conf"
F2B_F="$HR/etc/fail2ban/jail.d/ataraxie.conf"
APT_AUTO_F="$HR/etc/apt/apt.conf.d/20auto-upgrades"
USBG_F="$HR/etc/usbguard/rules.conf"
LOGINDEFS_F="$HR/etc/login.defs"
SUDO_F="$HR/etc/sudoers.d/ataraxie"   # sans point : sudo ignore les noms qui en contiennent
SUDOERS_MAIN="$HR/etc/sudoers"
TMOUT_F="$HR/etc/profile.d/ataraxie-tmout.sh"
LIMITS_F="$HR/etc/security/limits.d/ataraxie.conf"
JOURNALD_F="$HR/etc/systemd/journald.conf.d/ataraxie.conf"
DOCKER_F="$HR/etc/docker/daemon.json"

harden_usage() {
    cat <<'EOF'
Usage :
  hsf-linux-harden.sh --level NIVEAU [--apply] [--yes] [-o DOSSIER] [--role server|workstation]
  hsf-linux-harden.sh --all          [--apply] [--yes] [-o DOSSIER]
  hsf-linux-harden.sh --selection FICHIER [--apply] [--yes] [-o DOSSIER]
  hsf-linux-harden.sh --restore DOSSIER_DE_SAUVEGARDE [--yes]

  --level NIVEAU     essentiel (écarts High et Critical), standard, renforce, eleve ou maximal
                     (élevé + ajouts de durcissement, logiciels compris).
  --all              Corrige tout ce qui peut l'être (niveau maximal).
  --selection F      Fichier produit par l'interface ui/ (LEVEL, CATEGORIES, RULES, EXCLUDE_RULES).
  --apply            Applique le plan après confirmation (root obligatoire). Sans lui : aperçu seulement.
  --yes              Pas de demande de confirmation.
  --restore D        Remet l'état d'avant à partir d'un dossier harden-backup-*.
  -o, --output D     Dossier du plan, de la sauvegarde et du journal.
EOF
}

# --- Niveaux --------------------------------------------------------------------------------
hlevel_rank() { case "$1" in essentiel) echo 1 ;; standard) echo 2 ;; renforce) echo 3 ;; eleve) echo 4 ;; maximal) echo 5 ;; *) echo 0 ;; esac; }
hlevel_anssi() { case "$1" in essentiel) echo 1 ;; standard) echo 2 ;; renforce) echo 3 ;; *) echo 4 ;; esac; }

harden_target() {
    # harden_target index niveau : affiche « op|valeur » à poser, rien si aucune contrainte ne vaut à ce
    # niveau (règle hors champ : code 2), ou « manual » si les contraintes ne se concilient pas.
    local i=$1 lvl=$2 rec src doc dist rref rtitle rlevel rprec rnat rop rval lv n=0
    local -a recs=() cons=()
    [ -n "${R_REFS[i]}" ] && IFS="$RS" read -r -a recs <<< "${R_REFS[i]}"
    for rec in "${recs[@]+"${recs[@]}"}"; do
        IFS="$US" read -r src doc dist rref rtitle rlevel rprec rnat rop rval <<< "$rec"
        [ "$dist" != '*' ] && [ "$dist" != "$H_DISTRO" ] && continue
        n=$((n + 1))
        case "$src" in
            ANSSI) [ "$(level_rank "$rlevel")" -le "$(hlevel_anssi "$lvl")" ] || continue ;;
            CIS) lv=${rlevel%%|*}; [ "$H_ROLE" = workstation ] && lv=${rlevel##*|}; [ "$lv" = L2 ] && [ "$(hlevel_rank "$lvl")" -lt 3 ] && continue ;;
        esac
        cons+=("$rop|$(resolve_expected "$rval")")
    done
    if [ ${#cons[@]} -eq 0 ]; then
        [ "$n" -gt 0 ] && return 2
        cons=("${R_TOP[i]}|$(resolve_expected "${R_TVAL[i]}")")
    fi
    # Candidats : les valeurs citées par les contraintes ; on garde ceux qui les satisfont toutes (op_one de
    # l'audit). Nombre : le plus grand (le moins gênant qui reste conforme) ; umask : le moins restrictif ;
    # texte : le premier.
    local c op v cand best='' kind=num x
    local -a cands=()
    for c in "${cons[@]}"; do
        op=${c%%|*}; v=${c#*|}
        case "$op" in
            eq|ge|le) cands+=("$v"); is_int "$v" || kind=text ;;
            between) cands+=("${v%%:*}" "${v##*:}") ;;
            in) kind=text; local IFS=','; for x in $v; do cands+=("$x"); done; unset IFS ;;
            umask) kind=umask; cands+=("$v") ;;
            *) echo manual; return 0 ;;
        esac
    done
    for cand in "${cands[@]}"; do
        local good=1 d
        for d in "${cons[@]}"; do op_one "$cand" "${d%%|*}" "${d#*|}" || { good=0; break; }; done
        [ "$good" = 1 ] || continue
        if [ -z "$best" ]; then best=$cand
        elif [ "$kind" = num ] && [ "$cand" -gt "$best" ]; then best=$cand
        elif [ "$kind" = umask ] && [ $((8#$cand)) -lt $((8#$best)) ]; then best=$cand; fi
    done
    [ -n "$best" ] && echo "eq|$best" || echo manual
}

# --- Plan -----------------------------------------------------------------------------------
declare -a PLAN_A=() PLAN_M=()   # actions « type|cible|valeur|règle » et corrections manuelles « règle|raison »

harden_plan() {
    local lvl=$1 cats=$2 incl=$3 excl=$4 i rid ct arg t named s
    local -a w=()
    for i in "${!R_ID[@]}"; do
        [ "${R_STATUS[i]:-}" = NonCompliant ] || continue
        rid=${R_ID[i]}
        match_any "$rid" "$excl" && continue
        named=0; match_any "$rid" "$incl" && named=1
        if [ "$named" = 0 ]; then
            [ -n "$cats" ] && ! match_any "${R_CAT[i]}" "$cats" && continue
            [ "$lvl" = essentiel ] && [[ ! ${R_SEV[i]} =~ ^(Critical|High)$ ]] && continue
            [ "${R_EXTRA[i]:-}" = 1 ] && [ "$lvl" != maximal ] && continue
        fi
        t=$(harden_target "$i" "$lvl"); [ $? = 2 ] && [ "$named" = 0 ] && continue
        read -r -a w <<< "${R_CHECK[i]}"; ct=${w[0]}; arg=${w[1]:-}
        case "$ct" in
            sysctl)
                if [[ $t == eq\|* ]]; then PLAN_A+=("sysctl|$arg|${t#eq|}|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            sshd)
                if [[ $t == eq\|* ]]; then PLAN_A+=("sshd|$arg|${t#eq|}|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            sshd_idle)
                # Délai total = intervalle × nombre de relances : une seule relance, l'intervalle porte tout le délai.
                if [[ $t == eq\|* ]]; then PLAN_A+=("sshd|clientaliveinterval|${t#eq|}|$rid" "sshd|clientalivecountmax|1|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            logindefs)
                if [[ $t == eq\|* ]]; then PLAN_A+=("logindefs|$arg|${t#eq|}|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            sudo_default)
                case "$arg" in use_pty) PLAN_A+=("sudo|use_pty|Defaults use_pty|$rid") ;; logfile) PLAN_A+=("sudo|logfile|Defaults logfile=\"/var/log/sudo.log\"|$rid") ;; *) PLAN_M+=("$rid|Correction non automatisée pour ce type de contrôle") ;; esac ;;
            sudo_timeout)
                if [[ $t == eq\|* ]]; then PLAN_A+=("sudo|timestamp_timeout|Defaults timestamp_timeout=${t#eq|}|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            tmout)
                if [[ $t == eq\|* ]]; then PLAN_A+=("tmout|TMOUT|${t#eq|}|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            coredump) PLAN_A+=("coredump|core|0|$rid") ;;
            ctrlaltdel) PLAN_A+=("mask|ctrl-alt-del.target||$rid") ;;
            logs_persistent) PLAN_A+=("journald|Storage|persistent|$rid") ;;
            docker_daemon)
                if [[ $t == eq\|* ]]; then PLAN_A+=("docker|$arg|${t#eq|}|$rid"); else PLAN_M+=("$rid|Valeur attendue contradictoire entre référentiels"); fi ;;
            grub_perm)
                for s in "${!PERM_MODE[@]}"; do
                    case "$s" in */grub.cfg|*/user.cfg) { [ "${PERM_UID[$s]}" != 0 ] || [ $((8#${PERM_MODE[$s]} & 8#077)) -ne 0 ]; } && PLAN_A+=("perm|$s|600|$rid") ;; esac
                done ;;
            modules)
                for s in ${arg//,/ }; do PLAN_A+=("module|$s||$rid"); done ;;
            svcs_active)
                if [ "${R_TVAL[i]}" = 0 ]; then
                    for s in ${arg//,/ }; do { [ "${SVCA[$s]:-}" = active ] || [ "${SVCE[$s]:-}" = enabled ]; } && PLAN_A+=("svc_off|$s||$rid"); done
                elif [[ $arg == usbguard* ]]; then PLAN_A+=("install|usbguard||$rid")
                else PLAN_A+=("install|autoupdates||$rid"); fi ;;
            ssh_guard) PLAN_A+=("install|fail2ban||$rid") ;;
            *) PLAN_M+=("$rid|Correction non automatisée pour ce type de contrôle") ;;
        esac
    done
}

harden_print() {
    local a typ tgt val rid m
    say "Durcissement de $H_NAME ($H_ROLE, $H_DISTRO), niveau $HLEVEL : ${#PLAN_A[@]} correction(s) automatique(s), ${#PLAN_M[@]} manuelle(s)."
    for a in "${PLAN_A[@]+"${PLAN_A[@]}"}"; do
        IFS='|' read -r typ tgt val rid <<< "$a"
        case "$typ" in
            sysctl) say "  $rid  sysctl $tgt = $val" ;; sshd) say "  $rid  SSH : $tgt $val" ;;
            module) say "  $rid  module $tgt interdit" ;; svc_off) say "  $rid  service $tgt arrêté et désactivé" ;;
            install) say "  $rid  installation : $tgt" ;;
            logindefs) say "  $rid  login.defs : $tgt $val" ;; sudo) say "  $rid  sudo : $val" ;;
            tmout) say "  $rid  shell : TMOUT=$val (déconnexion après inactivité)" ;; coredump) say "  $rid  core dumps interdits" ;;
            mask) say "  $rid  $tgt masqué" ;;
            journald) say "  $rid  journald : Storage=persistent" ;; docker) say "  $rid  Docker : \"$tgt\": $val (daemon.json, Docker redémarré)" ;; perm) say "  $rid  $tgt : root, droits $val" ;;
        esac
    done
    [ ${#PLAN_M[@]} -gt 0 ] && say 'À corriger à la main (détail dans le plan) :'
    for m in "${PLAN_M[@]+"${PLAN_M[@]}"}"; do say "  ${m%%|*}  ${m#*|}"; done
}

harden_write_plan() {
    local f=$1 a m i
    {
        printf '# Ataraxie %s - plan de durcissement de %s, niveau %s, %s\n' "$HSF_VERSION" "$H_NAME" "$HLEVEL" "$(date '+%Y-%m-%d %H:%M')"
        printf 'type\tcible\tvaleur\tregle\n'
        for a in "${PLAN_A[@]+"${PLAN_A[@]}"}"; do printf '%s\n' "${a//|/$TAB}"; done
        for m in "${PLAN_M[@]+"${PLAN_M[@]}"}"; do
            for i in "${!R_ID[@]}"; do [ "${R_ID[i]}" = "${m%%|*}" ] && break; done
            printf 'manuel\t%s\t%s\t%s\n' "${m#*|}" "${R_REMED[i]}" "${m%%|*}"
        done
    } > "$f"
}

# --- Rapport HTML ---------------------------------------------------------------------------
declare -A ACT_ST=()   # statut de chaque action appliquée (index du plan) : ok ou ko

harden_html() {
    # harden_html fichier mode(apercu|applique) : plan, résultat et liste des corrections manuelles.
    local f=$1 mode=$2 i a typ tgt val rid m idx chg st cls cat lvlname n_ok=0 n_ko=0
    local -A RIX=() ROWS=() CNT=()
    for i in "${!R_ID[@]}"; do RIX[${R_ID[i]}]=$i; done
    case "$HLEVEL" in essentiel) lvlname=Essentiel ;; standard) lvlname=Standard ;; renforce) lvlname=Renforcé ;; eleve) lvlname=Élevé ;; *) lvlname=Maximal ;; esac
    for i in "${!PLAN_A[@]}"; do
        IFS='|' read -r typ tgt val rid <<< "${PLAN_A[i]}"; idx=${RIX[$rid]}
        case "$typ" in
            sysctl) chg="Paramètre noyau <code>$(html_esc "$tgt")</code> = $(html_esc "$val")" ;;
            sshd) chg="Option SSH <code>$(html_esc "$tgt") $(html_esc "$val")</code>" ;;
            module) chg="Module <code>$(html_esc "$tgt")</code> interdit" ;;
            svc_off) chg="Service <code>$(html_esc "$tgt")</code> arrêté et désactivé" ;;
            logindefs) chg="<code>/etc/login.defs</code> : <code>$(html_esc "$tgt $val")</code>" ;;
            sudo) chg="sudo : <code>$(html_esc "$val")</code>" ;;
            tmout) chg="Déconnexion du shell après $(html_esc "$val") s d'inactivité" ;;
            coredump) chg='Core dumps interdits (<code>* hard core 0</code>)' ;;
            mask) chg="<code>$(html_esc "$tgt")</code> masqué" ;;
            journald) chg='Journaux conservés sur disque (journald <code>Storage=persistent</code>)' ;;
            docker) chg="Docker : <code>\"$(html_esc "$tgt")\": $(html_esc "$val")</code> dans daemon.json" ;;
            perm) chg="<code>$(html_esc "$tgt")</code> : propriétaire root, droits $val" ;;
            install) case "$tgt" in fail2ban) chg='Installation de fail2ban (protection SSH)' ;; autoupdates) chg='Installation des mises à jour de sécurité automatiques' ;; usbguard) chg='Installation d’USBGuard' ;; *) chg="Installation : $(html_esc "$tgt")" ;; esac ;;
        esac
        case "$mode:${ACT_ST[$i]:-}" in apercu:*) st='Prévue'; cls=plan ;; *:ok) st='Appliquée'; cls=ok; n_ok=$((n_ok + 1)) ;; *) st='Non appliquée'; cls=ko; n_ko=$((n_ko + 1)) ;; esac
        cat=${R_CAT[idx]}
        ROWS[$cat]+="<tr><td>$(html_esc "${R_TITLE[idx]}")<br><small>${rid#HSF-L-}</small></td><td>${R_SEV[idx]}</td><td>$chg</td><td class=\"st $cls\">$st</td></tr>"
        CNT[$cat]=$(( ${CNT[$cat]:-0} + 1 ))
    done
    {
        printf '%s\n' '<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        printf '<title>Ataraxie - durcissement de %s</title>\n' "$(html_esc "$H_NAME")"
        harden_css
        printf '</head><body><div class="temper" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span></div>'
        printf '<header><p class="product">Ataraxie</p><h1>Durcissement de %s</h1><p class="ctx">%s, %s. %s le %s.</p></header><main>' \
            "$(html_esc "$H_NAME")" "$( [ "$H_ROLE" = workstation ] && echo Poste || echo Serveur)" "$(html_esc "$H_DISTRO")" \
            "$( [ "$mode" = apercu ] && echo 'Aperçu préparé' || echo 'Durcissement appliqué')" "$(date '+%d/%m/%Y à %H:%M')"
        printf '<section aria-labelledby="b"><h2 id="b">En bref</h2><div class="brief-grid"><div><p class="k">Niveau</p><p class="v"><span class="chip" style="--c:var(--t-%s)"></span>%s</p></div>' "$HLEVEL" "$lvlname"
        if [ "$mode" = apercu ]; then
            printf '<div><p class="k">Corrections automatiques prévues</p><p class="v"><b>%s</b></p><p class="note">Rien n'"'"'a été modifié : relancez avec --apply.</p></div>' "${#PLAN_A[@]}"
        else
            printf '<div><p class="k">Corrections appliquées</p><p class="v"><b>%s</b> sur %s</p><p class="note">%s non appliquée(s), détail au journal.</p></div>' "$n_ok" "${#PLAN_A[@]}" "$n_ko"
        fi
        printf '<div><p class="k">À faire à la main</p><p class="v"><b>%s</b></p><p class="note">Liste à cocher en fin de rapport.</p></div></div></section>' "${#PLAN_M[@]}"
        if [ "$mode" != apercu ]; then
            printf '<section class="undo"><h2>Revenir en arrière</h2><p>Chaque fichier et réglage modifié a été sauvegardé. Pour tout remettre comme avant :</p><pre>sudo %s --restore %s</pre></section>' "$(html_esc "$HARDEN_SELF")" "$(html_esc "$B")"
        fi
        printf '<section><h2>Ce que l'"'"'outil corrige</h2>'
        if [ ${#PLAN_A[@]} -eq 0 ]; then printf '<p>Aucune correction automatique pour ce niveau et cette sélection.</p>'; fi
        for cat in "${CAT_ORDER[@]}"; do
            [ -n "${ROWS[$cat]:-}" ] || continue
            printf '<h3>%s <small>(%s)</small></h3><table class="acts"><colgroup><col class="c1"><col class="c2"><col class="c3"><col class="c4"></colgroup><tr><th>Règle</th><th>Gravité</th><th>Changement</th><th>Statut</th></tr>%s</table>' "$(html_esc "${CAT_LABEL[$cat]}")" "${CNT[$cat]}" "${ROWS[$cat]}"
        done
        printf '</section><section><h2>À faire à la main</h2><p class="lead">L'"'"'outil ne touche pas à ces points : ils dépendent trop de chaque machine ou risquent de couper un accès. Cochez-les au fur et à mesure, puis relancez l'"'"'audit.</p>'
        if [ ${#PLAN_M[@]} -eq 0 ]; then printf '<p>Rien à faire à la main.</p>'; else printf '<ol class="todo">'; fi
        local sev
        for sev in Critical High Medium Low Info; do
            for m in "${PLAN_M[@]+"${PLAN_M[@]}"}"; do
                rid=${m%%|*}; idx=${RIX[$rid]}; [ "${R_SEV[idx]}" = "$sev" ] || continue
                local risk=${R_RISK[idx]} why=${m#*|}
                [[ $risk == Aucun.* ]] && risk=''
                [[ $why == 'Correction non automatisée'* ]] && why=''
                printf '<li><span class="box" aria-hidden="true"></span><div><p class="t">%s <small>%s, gravité %s</small></p><p><b>Comment :</b> %s</p>%s%s</div></li>' \
                    "$(html_esc "${R_TITLE[idx]}")" "${rid#HSF-L-}" "$sev" "$(html_esc "${R_REMED[idx]}")" \
                    "$( [ -n "$risk" ] && printf '<p><b>Attention :</b> %s</p>' "$(html_esc "$risk")")" "$( [ -n "$why" ] && printf '<p class="why">Non automatisé : %s.</p>' "$(html_esc "$why")")"
            done
        done
        [ ${#PLAN_M[@]} -gt 0 ] && printf '</ol>'
        printf '</section></main></body></html>\n'
    } > "$f"
}

harden_css() {
    cat <<'EOF'
<style>
:root{--bg:#eef1f3;--surface:#fff;--ink:#17222b;--muted:#55636e;--line:#c9d1d7;--focus:#2f5da8;--ok:#1f6b45;--ko:#a3261e;--t-essentiel:#e3c56b;--t-standard:#b9824a;--t-renforce:#7a4a8c;--t-eleve:#2f5da8;--t-maximal:#22384f;--font:"Segoe UI Variable Text","Segoe UI","SF Pro Text",-apple-system,Cantarell,"Noto Sans",Ubuntu,sans-serif;--font-display:"Segoe UI Variable Display","Segoe UI","SF Pro Display",-apple-system,Cantarell,"Noto Sans",sans-serif;--mono:ui-monospace,"Cascadia Mono",Consolas,"DejaVu Sans Mono",monospace}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 var(--font);color:var(--ink);background:var(--bg)}:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.temper{display:grid;grid-template-columns:repeat(5,1fr);height:8px}.temper span:nth-child(1){background:var(--t-essentiel)}.temper span:nth-child(2){background:var(--t-standard)}.temper span:nth-child(3){background:var(--t-renforce)}.temper span:nth-child(4){background:var(--t-eleve)}.temper span:nth-child(5){background:var(--t-maximal)}
header{background:var(--ink);color:#fff;padding:22px 32px 24px}header .product{margin:0 0 2px;color:#c3ccd3;font-weight:600}header h1{margin:0 0 6px;font:650 1.75rem/1.2 var(--font-display)}header .ctx{margin:0;color:#dfe6eb;max-width:80ch}
main{max-width:1180px;margin:0 auto;padding:8px 32px 48px}section{border-top:2px solid var(--ink);padding:18px 0 22px;margin-top:24px}
h2{font:650 1.25rem/1.3 var(--font-display);margin:0 0 12px}h3{font:650 1.0625rem/1.3 var(--font-display);margin:18px 0 8px}small{color:var(--muted);font-weight:400}code,pre{font-family:var(--mono);font-size:.875em}
.brief-grid{display:grid;grid-template-columns:repeat(3,1fr);background:var(--surface);border:1px solid var(--line)}.brief-grid>div{padding:16px 18px;border-left:1px solid var(--line)}.brief-grid>div:first-child{border-left:0}
.k{margin:0;color:var(--muted);font-size:.875rem}.v{margin:4px 0 0;font-size:1.0625rem}.v b{font:650 1.75rem/1.1 var(--font-display)}.note{margin:6px 0 0;color:var(--muted);font-size:.8125rem}
.chip{display:inline-block;width:14px;height:14px;background:var(--c);border:1px solid rgba(0,0,0,.25);vertical-align:-1px;margin-right:8px}
table{border-collapse:collapse;width:100%;background:var(--surface)}th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}th{background:#dde3e7;font-weight:650}
.acts{table-layout:fixed}.acts .c1{width:36%}.acts .c2{width:11%}.acts .c3{width:38%}.acts .c4{width:15%}td code{overflow-wrap:anywhere}
.st{font-weight:650;white-space:nowrap}.st.ok{color:var(--ok)}.st.ko{color:var(--ko)}.st.plan{color:var(--muted)}
section.undo{background:#e6edf6;border-top-color:var(--focus);padding:16px 18px}pre{background:var(--ink);color:#e9eef2;padding:12px 14px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.lead{max-width:80ch}.todo{list-style:none;margin:0;padding:0;counter-reset:t}.todo li{display:flex;gap:14px;background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--ink);padding:14px 16px;margin-bottom:10px;break-inside:avoid}
.todo li>div{min-width:0;overflow-wrap:anywhere}.todo .box{flex:0 0 20px;height:20px;border:2px solid var(--ink);margin-top:2px}.todo p{margin:0 0 6px;max-width:80ch}.todo .t{font-weight:650}.todo .why{color:var(--muted);font-size:.8125rem;margin:0}
@media (max-width:820px){header{padding:18px 16px}main{padding:4px 16px 40px}.brief-grid{grid-template-columns:1fr}.brief-grid>div{border-left:0;border-top:1px solid var(--line)}.brief-grid>div:first-child{border-top:0}table{display:block;overflow-x:auto}}
@media print{body{background:#fff}header{color:#000;background:#fff;border-bottom:2px solid #000}header .product,header .ctx{color:#333}pre{background:#fff;color:#000;border:1px solid #000}}
</style>
EOF
}

# --- Application et sauvegarde ----------------------------------------------------------------
B=''          # dossier de sauvegarde
declare -A SAVED_FILE=()

backup_file() {
    # Sauvegarde un fichier avant sa première modification (ou note qu'il n'existait pas).
    local f=$1
    [ -n "${SAVED_FILE[$f]:-}" ] && return 0
    SAVED_FILE[$f]=1
    if [ -e "$f" ]; then
        mkdir -p "$B/files"; local copy="$B/files/$(printf '%s' "$f" | tr '/' '_')"
        cp -p "$f" "$copy" && printf 'file\t%s\t%s\n' "$f" "$copy" >> "$B/manifest.tsv"
    else
        printf 'file\t%s\t\n' "$f" >> "$B/manifest.tsv"
    fi
}

set_kv_line() {
    # set_kv_line fichier clé ligne : remplace la ligne qui commence par « clé » ou l'ajoute.
    local f=$1 key=$2 line=$3
    mkdir -p "$(dirname "$f")"; touch "$f"
    grep -v -i -E "^[[:space:]]*${key}([[:space:]]|=|$)" "$f" > "$f.hsf" 2>/dev/null; printf '%s\n' "$line" >> "$f.hsf"
    mv "$f.hsf" "$f"; chmod 644 "$f"
}

pkg_installed() { if c_have dpkg-query; then dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; else rpm -q "$1" >/dev/null 2>&1; fi; }
pkg_install() {
    case "$H_FAMILY" in
        debian) DEBIAN_FRONTEND=noninteractive apt-get install -y "$1" >/dev/null 2>&1 || { apt-get update >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y "$1" >/dev/null 2>&1; } ;;
        rhel) dnf install -y "$1" >/dev/null 2>&1 ;;
        suse) zypper --non-interactive install "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}
pkg_remove() {
    case "$H_FAMILY" in
        debian) DEBIAN_FRONTEND=noninteractive apt-get remove -y "$1" >/dev/null 2>&1 ;;
        rhel) dnf remove -y "$1" >/dev/null 2>&1 ;; suse) zypper --non-interactive remove "$1" >/dev/null 2>&1 ;;
    esac
}
svc_save() { printf 'svc\t%s\t%s\t%s\n' "$1" "$(systemctl is-enabled "$1" 2>/dev/null | head -n1)" "$(systemctl is-active "$1" 2>/dev/null | head -n1)" >> "$B/manifest.tsv"; }
install_pkg() {
    # install_pkg paquet : note s'il était déjà là (pour le retrait au retour arrière), puis l'installe.
    local was=0; pkg_installed "$1" && was=1
    printf 'pkg\t%s\t%s\n' "$1" "$was" >> "$B/manifest.tsv"
    [ "$was" = 1 ] || pkg_install "$1"
}

harden_apply() {
    local a ai typ tgt val rid ok=0 ko=0 sshd_touched=0 sshd_include=1 sudo_touched=0 sudo_include=1
    local -a DK_IDX=()
    grep -qiE '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' "$SSHD_MAIN" 2>/dev/null || sshd_include=0
    grep -qE '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d' "$SUDOERS_MAIN" 2>/dev/null || sudo_include=0
    for ai in "${!PLAN_A[@]}"; do
        a=${PLAN_A[ai]}; IFS='|' read -r typ tgt val rid <<< "$a"
        local res=0
        case "$typ" in
            sysctl)
                printf 'sysctl\t%s\t%s\n' "$tgt" "$(sysctl -n "$tgt" 2>/dev/null)" >> "$B/manifest.tsv"
                backup_file "$SYSCTL_F"; set_kv_line "$SYSCTL_F" "${tgt//./\\.}" "$tgt = $val"
                sysctl -w "$tgt=$val" >/dev/null 2>&1 || res=1 ;;
            sshd)
                if [ "$sshd_include" = 0 ]; then
                    journal Warning Harden.Skipped "$H_NAME" "$rid" "$rid : sshd_config n'inclut pas sshd_config.d, option SSH à poser à la main" null; ko=$((ko + 1)); ACT_ST[$ai]=ko; continue
                fi
                backup_file "$SSHD_F"; set_kv_line "$SSHD_F" "$tgt" "$tgt $val"; sshd_touched=1 ;;
            logindefs)
                # Ne vaut que pour les comptes créés et les mots de passe changés ensuite.
                backup_file "$LOGINDEFS_F"; set_kv_line "$LOGINDEFS_F" "$tgt" "$tgt $val" ;;
            sudo)
                if [ "$sudo_include" = 0 ]; then
                    journal Warning Harden.Skipped "$H_NAME" "$rid" "$rid : /etc/sudoers n'inclut pas /etc/sudoers.d, directive sudo à poser à la main" null; ko=$((ko + 1)); ACT_ST[$ai]=ko; continue
                fi
                backup_file "$SUDO_F"; set_kv_line "$SUDO_F" "Defaults[[:space:]]+$tgt" "$val"; chmod 440 "$SUDO_F"; sudo_touched=1 ;;
            tmout)
                backup_file "$TMOUT_F"; mkdir -p "$(dirname "$TMOUT_F")"
                printf 'TMOUT=%s\nreadonly TMOUT\nexport TMOUT\n' "$val" > "$TMOUT_F"; chmod 644 "$TMOUT_F" ;;
            coredump)
                backup_file "$LIMITS_F"; set_kv_line "$LIMITS_F" '\*[[:space:]]+hard[[:space:]]+core' '* hard core 0' ;;
            docker) DK_IDX+=("$ai"); continue ;;   # appliqué en une fois après la boucle (un seul redémarrage)
            journald)
                backup_file "$JOURNALD_F"; mkdir -p "$(dirname "$JOURNALD_F")"
                printf '[Journal]\nStorage=persistent\n' > "$JOURNALD_F"; chmod 644 "$JOURNALD_F"
                systemctl restart systemd-journald >/dev/null 2>&1 || res=1 ;;
            perm)
                if [ -e "$HR$tgt" ]; then
                    printf 'perm\t%s\t%s\t%s\n' "$HR$tgt" "$(stat -c %a "$HR$tgt")" "$(stat -c %u:%g "$HR$tgt")" >> "$B/manifest.tsv"
                    { chown root:root "$HR$tgt" 2>/dev/null || [ -n "$HR" ]; } && chmod "$val" "$HR$tgt" || res=1
                else res=1; fi ;;
            mask)
                printf 'mask\t%s\t%s\n' "$tgt" "$(systemctl is-enabled "$tgt" 2>/dev/null | head -n1)" >> "$B/manifest.tsv"
                systemctl mask "$tgt" >/dev/null 2>&1 || res=1 ;;
            module)
                backup_file "$MOD_F"; set_kv_line "$MOD_F" "install $tgt" "install $tgt /bin/false"
                set_kv_line "$MOD_F" "blacklist $tgt" "blacklist $tgt" ;;
            svc_off)
                svc_save "$tgt"; systemctl disable --now "$tgt" >/dev/null 2>&1 || res=1 ;;
            install)
                case "$tgt" in
                    fail2ban)
                        install_pkg fail2ban || res=1
                        backup_file "$F2B_F"; mkdir -p "$(dirname "$F2B_F")"; printf '[sshd]\nenabled = true\n' > "$F2B_F"; chmod 644 "$F2B_F"
                        svc_save fail2ban; systemctl enable --now fail2ban >/dev/null 2>&1 || res=1 ;;
                    autoupdates)
                        if [ "$H_FAMILY" = debian ]; then
                            install_pkg unattended-upgrades || res=1
                            backup_file "$APT_AUTO_F"; mkdir -p "$(dirname "$APT_AUTO_F")"
                            printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > "$APT_AUTO_F"; chmod 644 "$APT_AUTO_F"
                            svc_save unattended-upgrades; systemctl enable --now unattended-upgrades >/dev/null 2>&1 || res=1
                        else
                            install_pkg dnf-automatic || res=1
                            svc_save dnf-automatic-install.timer; systemctl enable --now dnf-automatic-install.timer >/dev/null 2>&1 || res=1
                        fi ;;
                    usbguard)
                        install_pkg usbguard || res=1
                        # La liste autorise les périphériques présents : clavier et souris restent utilisables.
                        backup_file "$USBG_F"; mkdir -p "$(dirname "$USBG_F")"
                        usbguard generate-policy > "$USBG_F" 2>/dev/null || res=1
                        svc_save usbguard; [ "$res" = 0 ] && { systemctl enable --now usbguard >/dev/null 2>&1 || res=1; } ;;
                esac ;;
        esac
        if [ "$res" = 0 ]; then ACT_ST[$ai]=ok; else ACT_ST[$ai]=ko; fi
        if [ "$res" = 0 ]; then ok=$((ok + 1)); journal Audit Harden.Set "$H_NAME" "$rid" "$rid : $typ $tgt ${val}" null
        else ko=$((ko + 1)); journal Warning Harden.Error "$H_NAME" "$rid" "$rid : $typ $tgt non appliqué" null; fi
    done
    if [ "$sshd_touched" = 1 ]; then
        # Une configuration SSH refusée par sshd -t est retirée aussitôt : l'accès distant n'est pas mis en jeu.
        if sshd -t >/dev/null 2>&1; then
            systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1
        else
            harden_restore_files_only "$SSHD_F"
            for ai in "${!PLAN_A[@]}"; do [[ ${PLAN_A[ai]} == sshd\|* ]] && [ "${ACT_ST[$ai]}" = ok ] && { ACT_ST[$ai]=ko; ok=$((ok - 1)); ko=$((ko + 1)); }; done
            journal Error Harden.Error "$H_NAME" '' "Configuration SSH refusée par sshd -t : options SSH retirées" null
        fi
    fi
    if [ ${#DK_IDX[@]} -gt 0 ]; then
        local why=''
        if harden_docker; then
            for ai in "${DK_IDX[@]}"; do ACT_ST[$ai]=ok; ok=$((ok + 1)); IFS='|' read -r typ tgt val rid <<< "${PLAN_A[ai]}"; journal Audit Harden.Set "$H_NAME" "$rid" "$rid : Docker $tgt = $val" null; done
        else
            for ai in "${DK_IDX[@]}"; do ACT_ST[$ai]=ko; ko=$((ko + 1)); done
            journal Error Harden.Error "$H_NAME" '' "Docker non durci : $why" null
        fi
    fi
    if [ "$sudo_touched" = 1 ] && ! visudo -cf "$SUDO_F" >/dev/null 2>&1; then
        # Un fichier sudoers refusé par visudo est retiré aussitôt : sudo reste utilisable.
        harden_restore_files_only "$SUDO_F"
        for ai in "${!PLAN_A[@]}"; do [[ ${PLAN_A[ai]} == sudo\|* ]] && [ "${ACT_ST[$ai]}" = ok ] && { ACT_ST[$ai]=ko; ok=$((ok - 1)); ko=$((ko + 1)); }; done
        journal Error Harden.Error "$H_NAME" '' "Directives sudo refusées par visudo : retirées" null
    fi
    H_OK=$ok; H_KO=$ko
}

harden_docker() {
    # Écrit les clés dans daemon.json (live-restore compris), recharge Docker pour que live-restore protège les
    # conteneurs, puis redémarre. Docker qui ne repart pas : fichier d'origine remis et redémarrage. Renvoie 1
    # en cas d'échec, la raison dans $why.
    local ai typ tgt val rid kv='"live-restore": true' jq_expr='."live-restore" = true'
    [ "${DK[swarm]:-}" = active ] && { why='nœud Swarm (live-restore incompatible) : à corriger à la main'; return 1; }
    for ai in "${DK_IDX[@]}"; do
        IFS='|' read -r typ tgt val rid <<< "${PLAN_A[ai]}"
        [ "$tgt" = live-restore ] && continue
        kv+=", \"$tgt\": $val"; jq_expr+=" | .\"$tgt\" = $val"
    done
    if [ -s "$DOCKER_F" ]; then
        c_have jq || { why='daemon.json existe et jq est absent : fusion impossible sans risque'; return 1; }
        jq "$jq_expr" "$DOCKER_F" > "$DOCKER_F.hsf" 2>/dev/null || { rm -f "$DOCKER_F.hsf"; why='daemon.json illisible (JSON invalide)'; return 1; }
        backup_file "$DOCKER_F"; cat "$DOCKER_F.hsf" > "$DOCKER_F"; rm -f "$DOCKER_F.hsf"
    else
        backup_file "$DOCKER_F"; mkdir -p "$(dirname "$DOCKER_F")"; printf '{ %s }\n' "$kv" > "$DOCKER_F"; chmod 644 "$DOCKER_F"
    fi
    if c_have dockerd && dockerd --help 2>/dev/null | grep -q -- '--validate' && ! dockerd --validate --config-file "$DOCKER_F" >/dev/null 2>&1; then
        harden_restore_files_only "$DOCKER_F"; why='configuration refusée par dockerd --validate'; return 1
    fi
    systemctl reload docker >/dev/null 2>&1
    if ! systemctl restart docker >/dev/null 2>&1 || ! systemctl is-active --quiet docker; then
        harden_restore_files_only "$DOCKER_F"; systemctl restart docker >/dev/null 2>&1
        why="Docker n'a pas redémarré : daemon.json d'origine remis"; return 1
    fi
    return 0
}

harden_restore_files_only() {
    local want=$1 typ a b c
    while IFS=$'\t' read -r typ a b c; do
        [ "$typ" = file ] && [ "$a" = "$want" ] || continue
        if [ -n "$b" ]; then cp -p "$b" "$a"; else rm -f "$a"; fi
    done < "$B/manifest.tsv"
}

harden_restore() {
    # Rejoue la sauvegarde à l'envers : fichiers, valeurs sysctl, services, paquets.
    local dir=$1 typ a b c sshd_touched=0 journald_touched=0 docker_touched=0 n=0
    [ -r "$dir/manifest.tsv" ] || die HSF.HARD.010 "Sauvegarde introuvable : $dir/manifest.tsv"
    local mhost; IFS=$'\t' read -r typ mhost H_FAMILY < "$dir/manifest.tsv"
    [ "$typ" = meta ] || die HSF.HARD.010 "Sauvegarde illisible : $dir/manifest.tsv"
    [ -z "$HR" ] && [ "$mhost" != "$(hostname)" ] && die HSF.HARD.002 "Sauvegarde de $mhost, machine actuelle $(hostname) : restauration refusée."
    while IFS=$'\t' read -r typ a b c; do
        case "$typ" in
            file) if [ -n "$b" ]; then cp -p "$b" "$a"; else rm -f "$a"; fi; [ "$a" = "$SSHD_F" ] && sshd_touched=1; [ "$a" = "$JOURNALD_F" ] && journald_touched=1; [ "$a" = "$DOCKER_F" ] && docker_touched=1 ;;
            sysctl) [ -n "$b" ] && sysctl -w "$a=$b" >/dev/null 2>&1 ;;
            svc)
                if [ "$b" = enabled ]; then systemctl enable "$a" >/dev/null 2>&1; else systemctl disable "$a" >/dev/null 2>&1; fi
                if [ "$c" = active ]; then systemctl start "$a" >/dev/null 2>&1; else systemctl stop "$a" >/dev/null 2>&1; fi ;;
            pkg) [ "$b" = 0 ] && pkg_remove "$a" ;;
            mask) [ "$b" != masked ] && systemctl unmask "$a" >/dev/null 2>&1 ;;
            perm) chmod "$b" "$a"; chown "$c" "$a" 2>/dev/null ;;
            *) continue ;;
        esac
        n=$((n + 1))
    done < <(tac "$dir/manifest.tsv")
    [ "$journald_touched" = 1 ] && systemctl restart systemd-journald >/dev/null 2>&1
    [ "$docker_touched" = 1 ] && { systemctl reload docker >/dev/null 2>&1; systemctl restart docker >/dev/null 2>&1; }
    [ "$sshd_touched" = 1 ] && { systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1; }
    say "$n élément(s) restauré(s) depuis $dir. Relancez l'audit pour vérifier."
}

# Réponse de confirmation acceptée : o, oui, y ou yes, quelle que soit la casse (espaces ignorés).
harden_yes() { local a; a=$(printf '%s' "$1" | tr -d '[:space:]'); [[ ${a,,} =~ ^(o|oui|y|yes)$ ]]; }

# --- Programme principal ------------------------------------------------------------------------
harden_main() {
    local lvl='' all=0 sel='' apply=0 yes=0 out='' restore='' snapshot='' role=''
    while [ $# -gt 0 ]; do
        case "$1" in
            --level) lvl=$(lower "$2"); lvl=${lvl//é/e}; shift 2 ;;
            --all) all=1; shift ;;
            --selection) sel=$2; shift 2 ;;
            --apply) apply=1; shift ;;
            --yes) yes=1; shift ;;
            -o|--output) out=$2; shift 2 ;;
            --restore) restore=$2; shift 2 ;;
            --role) role=$(lower "$2"); shift 2 ;;
            --snapshot) snapshot=$2; shift 2 ;;
            -h|--help) harden_usage; return 0 ;;
            *) say "Option inconnue : $1"; harden_usage; return 2 ;;
        esac
    done
    [ "${BASH_VERSINFO[0]}" -ge 4 ] || die HSF.CORE.010 "Le durcissement exige Bash 4.3 ou ultérieur"
    if [ -n "$restore" ]; then
        [ "$(id -u)" = 0 ] || die HSF.HARD.001 "La restauration exige root."
        if [ "$yes" != 1 ]; then printf 'Restaurer l'"'"'état sauvegardé dans %s ? Répondez oui pour continuer (o, oui, y, yes) : ' "$restore" >&2; local ans; read -r ans < /dev/tty || ans=''; harden_yes "$ans" || { say 'Restauration abandonnée : rien n'"'"'a été modifié.'; return 0; }; fi
        harden_restore "$restore"; return 0
    fi
    # Choix : --all, --level ou --selection (fichier de l'interface).
    local cats='' incl='' excl=''
    if [ -n "$sel" ]; then
        selection_load "$sel"; lvl=$(lower "${SF_LEVEL:-standard}"); lvl=${lvl//é/e}
        cats=$(list_norm "$SF_CATS"); incl=$(rule_pats_norm "$SF_RULES"); excl=$(rule_pats_norm "$SF_EXCL")
    fi
    [ "$all" = 1 ] && lvl=maximal
    [ -n "$lvl" ] || { harden_usage; die HSF.HARD.004 "Choisir --level, --all ou --selection."; }
    [ "$(hlevel_rank "$lvl")" -gt 0 ] || die HSF.HARD.004 "Niveau inconnu : $lvl (essentiel, standard, renforce, eleve ou maximal)"
    [[ $role =~ ^(|server|workstation)$ ]] || die HSF.CONF.019 "--role : server ou workstation"
    [ -n "$snapshot" ] && [ -z "$HR" ] && die HSF.HARD.006 "--snapshot est réservé aux tests (HSF_HARDEN_ROOT)."
    HLEVEL=$lvl

    # Audit de la machine (catalogue complet, niveau maximal), comme hsf-linux-audit.sh.
    local catalog="$HSF_ROOT/rules/hsf-linux-rules.sh"
    # shellcheck source=rules/hsf-linux-rules.sh
    . "$catalog"
    catalog_categories
    mission_load ''
    level=maximal; minsev=''; minsev_set=0; level_apply; M[LEVEL]=maximal
    SELECTED='ANSSI,CIS,STIG'; ROLE_OPT=$role; ROLE_OPT_ORIGIN='Option --role'
    selection_resolve '' '' '' ''
    local stamp; stamp=$(date +%Y%m%d-%H%M%S)
    if [ -z "$out" ]; then
        local base="$HOME/.local/share/ataraxie"; [ "$(id -u)" = 0 ] && base=/var/lib/ataraxie
        out="$base/harden-$stamp"
    fi
    mkdir -p "$out" && chmod 700 "$out" || die HSF.CORE.012 "Dossier de sortie impossible à créer : $out"
    local snapdir=$snapshot
    if [ -z "$snapdir" ]; then
        local lst; lst=$(catalog_lists); IFS='|' read -r l1 l2 l3 l4 <<< "$lst"
        snapdir="$out/snapshot"; hsf_collect "$snapdir" "$l1" "$l2" "$l3" "$l4" 1 < /dev/null
    fi
    CSV_OUT=''; PLAN_OPS=''; PLAN_N=0; SUMMARY_ROWS=''; HOST_SECTIONS=''
    snapshot_load "$snapdir"; evaluate_host >/dev/null

    harden_plan "$lvl" "$cats" "$incl" "$excl"
    harden_print
    harden_write_plan "$out/harden-plan-$stamp.tsv"
    harden_html "$out/harden-report-$stamp.html" apercu
    say "Plan enregistré : $out/harden-plan-$stamp.tsv (rapport : $out/harden-report-$stamp.html)"
    if [ "$apply" != 1 ]; then say "Aperçu seulement : rien n'a été modifié. Ajoutez --apply pour appliquer."; return 0; fi
    [ ${#PLAN_A[@]} -gt 0 ] || { say 'Aucune correction automatique à appliquer.'; return 0; }
    [ "$(id -u)" = 0 ] || die HSF.HARD.001 "L'application exige root."
    say "[Avertissement] Certains réglages peuvent couper un accès (SSH par clé seulement, USBGuard…). Testez d'abord sur une machine de test ; la sauvegarde permet de revenir en arrière."
    if [ "$yes" != 1 ]; then
        printf 'Appliquer %s correction(s) sur %s ? Répondez oui pour continuer (o, oui, y, yes) : ' "${#PLAN_A[@]}" "$H_NAME" >&2
        local ans; read -r ans < /dev/tty || ans=''
        harden_yes "$ans" || { say 'Abandon : rien n'"'"'a été modifié.'; return 0; }
    fi
    B="$out/harden-backup-$stamp"; mkdir -p "$B"; printf 'meta\t%s\t%s\n' "$H_NAME" "$H_FAMILY" > "$B/manifest.tsv"
    journal_start "$out/harden-journal-$stamp.jsonl" "HARDEN-$stamp"
    journal Audit Harden.Start "$H_NAME" '' "Durcissement de $H_NAME, niveau $lvl : ${#PLAN_A[@]} correction(s)" null
    harden_apply
    journal Audit Harden.End "$H_NAME" '' "Durcissement terminé : $H_OK appliquée(s), $H_KO en échec" null
    harden_html "$out/harden-report-$stamp.html" applique
    say "$H_OK correction(s) appliquée(s), $H_KO en échec. Sauvegarde : $B"
    say "Rapport : $out/harden-report-$stamp.html"
    say "Pour revenir en arrière : $(dirname "$HARDEN_SELF")/hsf-linux-harden.sh --restore $B"
    say "Relancez l'audit pour vérifier le résultat. Certains réglages (modules, noyau) demandent un redémarrage."
}

[ -n "${HSF_HARDEN_LIBRARY:-}" ] && return 0
harden_main "$@"
