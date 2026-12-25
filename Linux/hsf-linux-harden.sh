#!/usr/bin/env bash
# Ataraxie - durcissement Linux : corrige les écarts de cette machine, avec retour arrière.
#
# Le script refait un audit de la machine (même moteur et même catalogue que hsf-linux-audit.sh), puis
# corrige les règles en écart qui entrent dans le niveau ou la sélection choisis. Sans --apply, rien n'est
# modifié : le plan est affiché et enregistré. Avec --apply, chaque fichier et chaque réglage touché est
# sauvegardé avant d'être changé ; --restore remet l'état d'avant.
#
# Corrigé automatiquement : paramètres noyau (sysctl), options SSH, modules noyau, services inutiles et, au
# niveau Maximal, les logiciels de durcissement (fail2ban, mises à jour automatiques, USBGuard). Le reste figure
# au plan comme correction manuelle.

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
    local c op v cand best='' allnum=1 hasge=0 hasle=0
    for c in "${cons[@]}"; do
        op=${c%%|*}; v=${c#*|}
        [[ $op =~ ^(eq|ge|le)$ ]] || { echo manual; return 0; }
        is_int "$v" || allnum=0
        [ "$op" = ge ] && hasge=1; [ "$op" = le ] && hasle=1
    done
    if [ "$allnum" = 0 ]; then
        # Valeurs texte : seulement si toutes les contraintes demandent la même valeur.
        v=${cons[0]#*|}
        for c in "${cons[@]}"; do [ "${c%%|*}" = eq ] && [ "${c#*|}" = "$v" ] || { echo manual; return 0; }; done
        echo "eq|$v"; return 0
    fi
    for c in "${cons[@]}"; do
        cand=${c#*|}; local good=1 d
        for d in "${cons[@]}"; do
            op=${d%%|*}; v=${d#*|}
            case "$op" in eq) [ "$cand" -eq "$v" ] || good=0 ;; ge) [ "$cand" -ge "$v" ] || good=0 ;; le) [ "$cand" -le "$v" ] || good=0 ;; esac
        done
        [ "$good" = 1 ] || continue
        if [ -z "$best" ]; then best=$cand
        elif [ "$hasge" = 1 ] && [ "$cand" -gt "$best" ]; then best=$cand
        elif [ "$hasge" = 0 ] && [ "$cand" -lt "$best" ]; then best=$cand; fi
    done
    [ -n "$best" ] && echo "eq|$best" || echo manual
    : "$hasle"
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
    grep -v -i -E "^[[:space:]]*${key}([[:space:]]|=)" "$f" > "$f.hsf" 2>/dev/null; printf '%s\n' "$line" >> "$f.hsf"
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
    local a typ tgt val rid ok=0 ko=0 sshd_touched=0 sshd_include=1
    grep -qiE '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' "$SSHD_MAIN" 2>/dev/null || sshd_include=0
    for a in "${PLAN_A[@]+"${PLAN_A[@]}"}"; do
        IFS='|' read -r typ tgt val rid <<< "$a"
        local res=0
        case "$typ" in
            sysctl)
                printf 'sysctl\t%s\t%s\n' "$tgt" "$(sysctl -n "$tgt" 2>/dev/null)" >> "$B/manifest.tsv"
                backup_file "$SYSCTL_F"; set_kv_line "$SYSCTL_F" "${tgt//./\\.}" "$tgt = $val"
                sysctl -w "$tgt=$val" >/dev/null 2>&1 || res=1 ;;
            sshd)
                if [ "$sshd_include" = 0 ]; then
                    journal Warning Harden.Skipped "$H_NAME" "$rid" "$rid : sshd_config n'inclut pas sshd_config.d, option SSH à poser à la main" null; ko=$((ko + 1)); continue
                fi
                backup_file "$SSHD_F"; set_kv_line "$SSHD_F" "$tgt" "$tgt $val"; sshd_touched=1 ;;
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
        if [ "$res" = 0 ]; then ok=$((ok + 1)); journal Audit Harden.Set "$H_NAME" "$rid" "$rid : $typ $tgt ${val}" null
        else ko=$((ko + 1)); journal Warning Harden.Error "$H_NAME" "$rid" "$rid : $typ $tgt non appliqué" null; fi
    done
    if [ "$sshd_touched" = 1 ]; then
        # Une configuration SSH refusée par sshd -t est retirée aussitôt : l'accès distant n'est pas mis en jeu.
        if sshd -t >/dev/null 2>&1; then
            systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1
        else
            harden_restore_files_only "$SSHD_F"
            journal Error Harden.Error "$H_NAME" '' "Configuration SSH refusée par sshd -t : options SSH retirées" null; ko=$((ko + 1))
        fi
    fi
    H_OK=$ok; H_KO=$ko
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
    local dir=$1 typ a b c sshd_touched=0 n=0
    [ -r "$dir/manifest.tsv" ] || die HSF.HARD.010 "Sauvegarde introuvable : $dir/manifest.tsv"
    local mhost; IFS=$'\t' read -r typ mhost H_FAMILY < "$dir/manifest.tsv"
    [ "$typ" = meta ] || die HSF.HARD.010 "Sauvegarde illisible : $dir/manifest.tsv"
    [ -z "$HR" ] && [ "$mhost" != "$(hostname)" ] && die HSF.HARD.002 "Sauvegarde de $mhost, machine actuelle $(hostname) : restauration refusée."
    while IFS=$'\t' read -r typ a b c; do
        case "$typ" in
            file) if [ -n "$b" ]; then cp -p "$b" "$a"; else rm -f "$a"; fi; [ "$a" = "$SSHD_F" ] && sshd_touched=1 ;;
            sysctl) [ -n "$b" ] && sysctl -w "$a=$b" >/dev/null 2>&1 ;;
            svc)
                if [ "$b" = enabled ]; then systemctl enable "$a" >/dev/null 2>&1; else systemctl disable "$a" >/dev/null 2>&1; fi
                if [ "$c" = active ]; then systemctl start "$a" >/dev/null 2>&1; else systemctl stop "$a" >/dev/null 2>&1; fi ;;
            pkg) [ "$b" = 0 ] && pkg_remove "$a" ;;
            *) continue ;;
        esac
        n=$((n + 1))
    done < <(tac "$dir/manifest.tsv")
    [ "$sshd_touched" = 1 ] && { systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1; }
    say "$n élément(s) restauré(s) depuis $dir. Relancez l'audit pour vérifier."
}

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
        if [ "$yes" != 1 ]; then printf 'Restaurer l'"'"'état sauvegardé dans %s ? Tapez OUI pour continuer : ' "$restore" >&2; local ans; read -r ans < /dev/tty || ans=''; [ "$ans" = OUI ] || { say 'Restauration abandonnée : rien n'"'"'a été modifié.'; return 0; }; fi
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
    say "Plan enregistré : $out/harden-plan-$stamp.tsv"
    if [ "$apply" != 1 ]; then say "Aperçu seulement : rien n'a été modifié. Ajoutez --apply pour appliquer."; return 0; fi
    [ ${#PLAN_A[@]} -gt 0 ] || { say 'Aucune correction automatique à appliquer.'; return 0; }
    [ "$(id -u)" = 0 ] || die HSF.HARD.001 "L'application exige root."
    say "[Avertissement] Certains réglages peuvent couper un accès (SSH par clé seulement, USBGuard…). Testez d'abord sur une machine de test ; la sauvegarde permet de revenir en arrière."
    if [ "$yes" != 1 ]; then
        printf 'Appliquer %s correction(s) sur %s ? Tapez OUI pour continuer : ' "${#PLAN_A[@]}" "$H_NAME" >&2
        local ans; read -r ans < /dev/tty || ans=''
        [ "$ans" = OUI ] || { say 'Abandon : rien n'"'"'a été modifié.'; return 0; }
    fi
    B="$out/harden-backup-$stamp"; mkdir -p "$B"; printf 'meta\t%s\t%s\n' "$H_NAME" "$H_FAMILY" > "$B/manifest.tsv"
    journal_start "$out/harden-journal-$stamp.jsonl" "HARDEN-$stamp"
    journal Audit Harden.Start "$H_NAME" '' "Durcissement de $H_NAME, niveau $lvl : ${#PLAN_A[@]} correction(s)" null
    harden_apply
    journal Audit Harden.End "$H_NAME" '' "Durcissement terminé : $H_OK appliquée(s), $H_KO en échec" null
    say "$H_OK correction(s) appliquée(s), $H_KO en échec. Sauvegarde : $B"
    say "Pour revenir en arrière : $(dirname "$HARDEN_SELF")/hsf-linux-harden.sh --restore $B"
    say "Relancez l'audit pour vérifier le résultat. Certains réglages (modules, noyau) demandent un redémarrage."
}

[ -n "${HSF_HARDEN_LIBRARY:-}" ] && return 0
harden_main "$@"
