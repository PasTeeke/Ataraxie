#!/usr/bin/env bash
# =============================================================================================
# Ataraxie - audit du durcissement des hôtes Linux, en lecture seule.
#
# Compare des serveurs et postes Linux (Debian, Ubuntu, RHEL et dérivés, SUSE) aux référentiels
# ANSSI-BP-028, CIS et DISA STIG, toujours distingués : chaque règle donne un verdict séparé pour
# chaque référentiel et le rapport calcule un indice de conformité par référentiel.
#
# Principes repris d'ADSecFramework et de la version Windows :
#   - collecte, analyse et action séparées ; l'instantané haché peut être réévalué hors ligne ;
#   - lecture seule : aucune modification de l'hôte audité (le cache des paquets n'est même pas
#     rafraîchi) ; seule écriture, un dossier temporaire supprimé en fin de collecte distante ;
#   - aucune donnée secrète collectée (ni empreinte de mot de passe, ni clé) ;
#   - NotEvaluated avec sa cause plutôt qu'un faux « conforme » ;
#   - profils Standard (local, sans root) et Privilégié (root ou SSH, sur autorisation écrite) ;
#   - journal JSONL chaîné SHA-256, dérogations à échéance, score de risque par catégorie ;
#   - remédiation proposée, jamais appliquée.
#
# Évaluation : Bash 4.3 ou ultérieur, coreutils GNU. Collecte sur la cible : Bash 3.2 ou ultérieur.
# =============================================================================================
set -o pipefail
umask 077
# Paramètres régionaux d'origine, conservés pour l'assistant interactif (affichage des accents).
HSF_LOCALE_ORIG=${LC_ALL:-${LC_CTYPE:-${LANG:-}}}
export LC_ALL=C

HSF_VERSION='1.2.0'
HSF_SCHEMA='1.0'
HSF_SELF="${BASH_SOURCE[0]:-$0}"
HSF_ROOT="$(cd "$(dirname "$HSF_SELF")" 2>/dev/null && pwd)"
TAB=$'\t'

usage() {
    cat <<'EOF'
Usage : hsf-linux-audit.sh [options]

  Audit local (profil Standard par défaut) :
    hsf-linux-audit.sh [-m mission.conf] [-o dossier]

  Collecte SSH (profil Privilégié) :
    hsf-linux-audit.sh -p privileged -m mission.conf -H "srv1,srv2" [-u auditeur] [-i clé] [--sudo]
    hsf-linux-audit.sh -p privileged -m mission.conf -f hotes.txt --sudo

  Réévaluation hors ligne :
    hsf-linux-audit.sh -s dossier_snapshot [-m mission.conf] [-e derogations.conf]

  Assistant interactif (listes à choix et à cocher) :
    hsf-linux-audit.sh -I

Options :
  -p, --profile standard|privileged   Profil d'exécution (standard par défaut).
  -m, --mission FICHIER               Fiche de mission (obligatoire en profil privilégié).
  -e, --exceptions FICHIER            Dérogations (sinon EXCEPTIONS_FILE de la mission).
  -o, --output DOSSIER                Dossier de sortie.
  -H, --hosts LISTE                   Hôtes SSH séparés par des virgules.
  -f, --hosts-file FICHIER            Un hôte par ligne (# pour les commentaires).
  -u, --ssh-user UTILISATEUR          Compte SSH (sinon celui de ~/.ssh/config).
  -i, --identity FICHIER              Clé SSH.
      --ssh-port PORT                 Port SSH.
      --sudo                          Collecte distante par « sudo -n » (root sans mot de passe interactif).
  -s, --from-snapshot DOSSIER         Évalue des instantanés déjà collectés.
      --collect-only                  Collecte sans évaluer.
  -r, --referentials LISTE            ANSSI,CIS,STIG (sinon ceux de la mission, sinon les trois).
      --role server|workstation       Rôle des hôtes (sinon fiche de mission, sinon détection :
                                      environnement graphique = poste). Demandé en lancement local.
      --quick                         Saute la recherche des répertoires inscriptibles par tous.
      --ack-untrusted-host            Acquitte le profil privilégié hors des postes approuvés.
      --verify-log FICHIER            Vérifie la chaîne d'un journal journal.jsonl.
      --no-html                       Pas de rapport HTML.

Choix des contrôles (l'évaluation seule est restreinte ; l'instantané reste complet) :
  -I, --interactive                   Assistant : action, profil, cibles, référentiels, catégories,
                                      sévérité, règle par règle ; affiche la commande équivalente.
      --text-menu                     Assistant en menus texte même si whiptail ou dialog est présent.
      --category LISTE                Catégories : SSH,ACC,SUDO,KRN,NET,FS,SVC,LOG,MAC,BOOT,UPD,INT,CRY.
      --rule LISTE                    Règles ajoutées, quelle que soit leur sévérité (SSH-001, KRN-*…).
      --exclude-rule LISTE            Règles exclues.
      --min-severity NIVEAU           Critical, High, Medium, Low ou Info (toutes, par défaut).
      --selection FICHIER             Sélection enregistrée (les options ci-dessus la complètent).
      --save-selection FICHIER        Enregistre la sélection retenue pour la réutiliser.
  -h, --help                          Cette aide.
EOF
}

# =============================================================================================
# Collecteur (lecture seule, autonome, compatible Bash 3.2) : exécuté localement ou sur la cible
# =============================================================================================
c_clean() { tr -d '\r' | tr '\t\n' '  ' | sed 's/[[:space:]]*$//'; }
c_err() { printf '%s\t%s\n' "$1" "$(printf '%s' "$2" | c_clean)" >> "$C_DIR/errors.tsv"; }
c_osr() { sed -n "s/^$1=//p" /etc/os-release 2>/dev/null | head -n1 | tr -d '"' | c_clean; }
c_have() { command -v "$1" >/dev/null 2>&1; }
c_graphical() {
    # Nom du gestionnaire de session graphique installé, ou rien : sert à distinguer un poste d'un serveur.
    local b d
    for b in gdm3 gdm lightdm sddm lxdm xdm slim; do
        for d in /usr/sbin /usr/bin; do [ -x "$d/$b" ] && { printf '%s\n' "$b"; return 0; }; done
    done
    [ -L /etc/systemd/system/display-manager.service ] && { printf 'display-manager.service\n'; return 0; }
    return 1
}

c_sshd_parse() {
    # Lecture des fichiers sshd_config quand « sshd -T » est impossible : première valeur trouvée,
    # Include suivis, lecture arrêtée au premier bloc Match (comme sshd pour la configuration globale).
    local file=$1 depth=${2:-0} line key val inc f
    [ "$depth" -gt 8 ] && return 0
    [ -r "$file" ] || { C_SSHD_UNREADABLE=1; return 0; }
    local raw
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%%#*}
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [ -z "$line" ] && continue
        raw=${line%%[[:space:]=]*}
        key=$(printf '%s' "$raw" | tr 'A-Z' 'a-z')
        val=${line#"$raw"}
        val="${val#"${val%%[![:space:]=]*}"}"
        if [ "$key" = "match" ]; then C_SSHD_STOP=1; return 0; fi
        if [ "$key" = "include" ]; then
            for inc in $val; do
                case "$inc" in /*) ;; *) inc="/etc/ssh/$inc" ;; esac
                for f in $inc; do
                    [ -e "$f" ] && c_sshd_parse "$f" $((depth + 1))
                    [ "${C_SSHD_STOP:-0}" = 1 ] && return 0
                done
            done
            continue
        fi
        if ! grep -q "^${key}${TAB}" "$C_DIR/sshd.tsv" 2>/dev/null; then
            printf '%s\t%s\n' "$key" "$val" >> "$C_DIR/sshd.tsv"
        fi
    done < "$file"
}

hsf_collect() {
    # $1 : dossier de sortie ; $2 : clés sysctl ; $3 : paquets ; $4 : modules ; $5 : services ;
    # $6 : 1 pour sauter la recherche des répertoires inscriptibles.
    C_DIR=$1
    local sysctl_keys=$2 packages=$3 modules=$4 services=$5 quick=${6:-0}
    local k v p m s n f uidmin
    mkdir -p "$C_DIR" || return 1
    : > "$C_DIR/errors.tsv"

    # --- Faits
    {
        printf 'hostname\t%s\n' "$( (hostname 2>/dev/null || uname -n) | c_clean)"
        printf 'fqdn\t%s\n' "$( (hostname -f 2>/dev/null || hostname 2>/dev/null) | c_clean)"
        printf 'os_id\t%s\n' "$(c_osr ID)"
        printf 'os_version_id\t%s\n' "$(c_osr VERSION_ID)"
        printf 'os_pretty\t%s\n' "$(c_osr PRETTY_NAME)"
        printf 'os_id_like\t%s\n' "$(c_osr ID_LIKE)"
        printf 'kernel\t%s\n' "$(uname -r | c_clean)"
        printf 'arch\t%s\n' "$(uname -m | c_clean)"
        printf 'uid\t%s\n' "$(id -u)"
        printf 'user\t%s\n' "$(id -un 2>/dev/null | c_clean)"
        printf 'collected_at\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'collected_epoch\t%s\n' "$(date -u +%s)"
        printf 'collector_version\t%s\n' "$HSF_VERSION"
        printf 'virt\t%s\n' "$( (systemd-detect-virt 2>/dev/null || echo inconnu) | c_clean)"
        if [ -d /run/systemd/system ]; then printf 'init\tsystemd\n'; else printf 'init\tautre\n'; fi
        printf 'uptime_s\t%s\n' "$(cut -d. -f1 /proc/uptime 2>/dev/null)"
        if v=$(c_graphical); then printf 'graphical\t1\ngraphical_source\t%s\n' "$v"; else printf 'graphical\t0\n'; fi
    } > "$C_DIR/facts.tsv"

    # --- Paramètres du noyau (lus dans /proc/sys)
    : > "$C_DIR/sysctl.tsv"
    for k in $(printf '%s' "$sysctl_keys" | tr ',' ' '); do
        f="/proc/sys/$(printf '%s' "$k" | tr '.' '/')"
        if [ -r "$f" ]; then v=$(head -n1 "$f" 2>/dev/null | c_clean); else v='__absent__'; fi
        printf '%s\t%s\n' "$k" "$v" >> "$C_DIR/sysctl.tsv"
    done
    cat /proc/cmdline > "$C_DIR/cmdline.txt" 2>/dev/null

    # --- SSH : configuration effective (sshd -T, root) ou lecture des fichiers
    : > "$C_DIR/sshd.tsv"
    if c_have sshd || [ -x /usr/sbin/sshd ]; then
        local sshd_bin
        sshd_bin=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
        if [ "$(id -u)" = 0 ] && "$sshd_bin" -T > "$C_DIR/sshd_T.txt" 2>/dev/null && [ -s "$C_DIR/sshd_T.txt" ]; then
            awk '{k=tolower($1); $1=""; sub(/^ /,""); if (!(k in s)) {s[k]=1; printf "%s\t%s\n", k, $0}}' "$C_DIR/sshd_T.txt" > "$C_DIR/sshd.tsv"
            printf 'effective\n' > "$C_DIR/sshd_state.txt"
        else
            C_SSHD_UNREADABLE=0; C_SSHD_STOP=0
            c_sshd_parse /etc/ssh/sshd_config 0
            if [ "${C_SSHD_UNREADABLE:-0}" = 1 ] && [ ! -s "$C_DIR/sshd.tsv" ]; then printf 'unreadable\n' > "$C_DIR/sshd_state.txt"
            else printf 'parsed\n' > "$C_DIR/sshd_state.txt"; fi
        fi
        rm -f "$C_DIR/sshd_T.txt"
        "$sshd_bin" -V 2>&1 | head -n1 | c_clean > "$C_DIR/sshd_version.txt"
    else
        printf 'absent\n' > "$C_DIR/sshd_state.txt"
    fi

    # --- Comptes, PAM, login.defs (aucune empreinte de mot de passe n'est copiée)
    grep -Ev '^[[:space:]]*(#|$)' /etc/login.defs 2>/dev/null | awk '{print $1 "\t" $2}' > "$C_DIR/logindefs.tsv"
    uidmin=$(awk '$1=="UID_MIN"{print $2}' "$C_DIR/logindefs.tsv"); [ -z "$uidmin" ] && uidmin=1000
    printf 'uid_min\t%s\n' "$uidmin" >> "$C_DIR/facts.tsv"
    : > "$C_DIR/accounts.tsv"
    if [ -r /etc/shadow ]; then
        awk -F: 'NR==FNR {st=($2=="")?"empty":(($2 ~ /^[!*]/)?"locked":"set"); pw[$1]=st; next}
                 {s=pw[$1]; if (s=="") s="noshadow"; print $1 "\t" $3 "\t" $4 "\t" $7 "\t" s}' /etc/shadow /etc/passwd > "$C_DIR/accounts.tsv"
    else
        awk -F: '{print $1 "\t" $3 "\t" $4 "\t" $7 "\tunreadable"}' /etc/passwd > "$C_DIR/accounts.tsv"
        c_err shadow '/etc/shadow illisible (profil Standard)'
    fi
    cat /etc/shells > "$C_DIR/shells.txt" 2>/dev/null
    : > "$C_DIR/pam.txt"
    for f in /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/su /etc/pam.d/sshd /etc/pam.d/login; do
        [ -r "$f" ] && { printf '### %s\n' "$f"; grep -Ev '^[[:space:]]*(#|$)' "$f"; } >> "$C_DIR/pam.txt"
    done
    : > "$C_DIR/pwquality.txt"
    for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf; do
        [ -r "$f" ] && grep -Ev '^[[:space:]]*(#|$)' "$f" >> "$C_DIR/pwquality.txt"
    done
    grep -Ev '^[[:space:]]*(#|$)' /etc/security/faillock.conf > "$C_DIR/faillock.txt" 2>/dev/null
    : > "$C_DIR/tmout.txt"
    for f in /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc /etc/bashrc /etc/profile.local; do
        [ -r "$f" ] && grep -hE '^[[:space:]]*((readonly|export|declare[[:space:]]+-[a-zA-Z]+|typeset[[:space:]]+-[a-zA-Z]+)[[:space:]]+)*TMOUT=[0-9]+' "$f" 2>/dev/null \
            | sed -E 's/.*TMOUT=([0-9]+).*/\1/' >> "$C_DIR/tmout.txt"
    done
    : > "$C_DIR/limits.txt"
    for f in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
        [ -r "$f" ] && grep -Ev '^[[:space:]]*(#|$)' "$f" >> "$C_DIR/limits.txt"
    done
    : > "$C_DIR/coredump.txt"
    for f in /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf; do
        [ -r "$f" ] && grep -Ev '^[[:space:]]*(#|$)' "$f" >> "$C_DIR/coredump.txt"
    done

    # --- sudo (root requis pour lire /etc/sudoers)
    if [ -r /etc/sudoers ]; then
        { printf '### /etc/sudoers\n'; grep -Ev '^[[:space:]]*(#[^i]|#$|$)' /etc/sudoers
          for f in /etc/sudoers.d/*; do
              case "$f" in *~|*.*) continue ;; esac
              [ -r "$f" ] && { printf '### %s\n' "$f"; grep -Ev '^[[:space:]]*(#[^i]|#$|$)' "$f"; }
          done; } > "$C_DIR/sudoers.txt" 2>/dev/null
    else
        c_err sudoers '/etc/sudoers illisible (profil Standard)'
    fi

    # --- Montages, partitions et répertoires inscriptibles
    cat /proc/self/mounts > "$C_DIR/mounts.txt" 2>/dev/null
    if [ "$quick" = 1 ]; then
        c_err ww_dirs 'Recherche sautée (--quick)'
    else
        : > "$C_DIR/ww_dirs.txt"
        for m in $(awk '$3 ~ /^(ext[234]|xfs|btrfs|tmpfs|zfs|jfs|reiserfs|f2fs)$/ && $2 !~ /^\/(proc|sys|run\/user)/ {print $2}' /proc/self/mounts | sort -u); do
            if c_have timeout; then
                timeout 120 find "$m" -xdev -type d -perm -0002 ! -perm -1000 -print 2>/dev/null >> "$C_DIR/ww_dirs.txt"
                [ $? = 124 ] && c_err ww_dirs "Recherche interrompue après 120 s sur $m"
            else
                find "$m" -xdev -type d -perm -0002 ! -perm -1000 -print 2>/dev/null >> "$C_DIR/ww_dirs.txt"
            fi
        done
        sort -u -o "$C_DIR/ww_dirs.txt" "$C_DIR/ww_dirs.txt"
    fi

    # --- Droits des fichiers sensibles
    : > "$C_DIR/perms.tsv"
    for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg /boot/efi/EFI/*/grub.cfg; do
        [ -e "$f" ] && stat -c '%n\t%a\t%u\t%g' "$f" 2>/dev/null | sed 's/\\t/\t/g' >> "$C_DIR/perms.tsv"
    done

    # --- Chargeur de démarrage : présence d'un mot de passe (jamais l'empreinte)
    local pw=0 readable=0
    for f in /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg /boot/efi/EFI/*/grub.cfg /boot/efi/EFI/*/user.cfg; do
        [ -e "$f" ] || continue
        if [ -r "$f" ]; then
            readable=1
            grep -qE '^[[:space:]]*(password_pbkdf2|GRUB2_PASSWORD=)' "$f" && pw=1
        fi
    done
    printf 'readable\t%s\npassword\t%s\n' "$readable" "$pw" > "$C_DIR/grub.tsv"

    # --- Paquets, services, modules
    : > "$C_DIR/packages.tsv"
    for p in $(printf '%s' "$packages" | tr ',' ' '); do
        if c_have dpkg-query; then
            dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' && v=1 || v=0
        elif c_have rpm; then
            rpm -q "$p" >/dev/null 2>&1 && v=1 || v=0
        else v='?'; fi
        printf '%s\t%s\n' "$p" "$v" >> "$C_DIR/packages.tsv"
    done
    : > "$C_DIR/services.tsv"
    if c_have systemctl; then
        for s in $(printf '%s' "$services" | tr ',' ' '); do
            printf '%s\t%s\t%s\n' "$s" "$(systemctl is-enabled "$s" 2>/dev/null | head -n1 | c_clean)" "$(systemctl is-active "$s" 2>/dev/null | head -n1 | c_clean)" >> "$C_DIR/services.tsv"
        done
    else
        c_err services 'systemctl absent'
    fi
    : > "$C_DIR/modules.tsv"
    for m in $(printf '%s' "$modules" | tr ',' ' '); do
        n=$(printf '%s' "$m" | tr '-' '_')
        if grep -q "^${n} " /proc/modules 2>/dev/null; then v=1; else v=0; fi
        if ! c_have modprobe; then printf '%s\t%s\t?\tmodprobe absent\n' "$m" "$v" >> "$C_DIR/modules.tsv"; continue; fi
        s=$(modprobe -n -v "$m" 2>&1 | head -n3 | c_clean)
        if printf '%s' "$s" | grep -Eq 'install[[:space:]]+/(usr/)?bin/(false|true)'; then k=1
        elif printf '%s' "$s" | grep -qiE 'not found|FATAL'; then k=1
        else k=0; fi
        printf '%s\t%s\t%s\t%s\n' "$m" "$v" "$k" "$s" >> "$C_DIR/modules.tsv"
    done

    # --- Journalisation
    if c_have auditctl && [ "$(id -u)" = 0 ]; then
        auditctl -s > "$C_DIR/audit_status.txt" 2>/dev/null
        auditctl -l > "$C_DIR/audit_rules.txt" 2>/dev/null
    else
        : > "$C_DIR/audit_rules.txt"
        for f in /etc/audit/rules.d/*.rules /etc/audit/audit.rules; do
            [ -r "$f" ] && grep -Ev '^[[:space:]]*(#|$)' "$f" >> "$C_DIR/audit_rules.txt"
        done
        printf 'source\tfichiers\n' > "$C_DIR/audit_status.txt"
        [ "$(id -u)" = 0 ] || c_err audit 'auditctl exige root : règles lues dans les fichiers lisibles seulement'
    fi
    {
        v=''
        for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf /usr/lib/systemd/journald.conf.d/*.conf; do
            [ -r "$f" ] && { s=$(grep -E '^[[:space:]]*Storage=' "$f" | tail -n1 | cut -d= -f2 | c_clean); [ -n "$s" ] && v=$s; }
        done
        printf 'journald_storage\t%s\n' "$v"
        if [ -d /var/log/journal ]; then printf 'var_log_journal\t1\n'; else printf 'var_log_journal\t0\n'; fi
        n=0
        for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
            [ -r "$f" ] && grep -Ev '^[[:space:]]*#' "$f" | grep -Eq '(^|[[:space:]])@@?[A-Za-z0-9\[]|omfwd|omrelp' && n=1
        done
        for f in /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf; do
            [ -r "$f" ] && grep -Ev '^[[:space:]]*#' "$f" | grep -Eq '(network|tcp|udp|syslog)[[:space:]]*\(' && n=1
        done
        printf 'remote_forward\t%s\n' "$n"
    } > "$C_DIR/logs.tsv"

    # --- Contrôle d'accès obligatoire
    {
        if c_have getenforce; then printf 'selinux\t%s\n' "$(getenforce 2>/dev/null | c_clean)"; else printf 'selinux\tabsent\n'; fi
        printf 'selinux_config\t%s\n' "$(sed -n 's/^SELINUX=//p' /etc/selinux/config 2>/dev/null | c_clean)"
        printf 'apparmor_enabled\t%s\n' "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null | c_clean)"
        if c_have aa-status && [ "$(id -u)" = 0 ]; then
            s=$(aa-status 2>/dev/null)
            printf 'aa_enforce\t%s\n' "$(printf '%s\n' "$s" | sed -n 's/^\([0-9]*\) profiles are in enforce mode.*/\1/p' | head -n1)"
            printf 'aa_complain\t%s\n' "$(printf '%s\n' "$s" | sed -n 's/^\([0-9]*\) profiles are in complain mode.*/\1/p' | head -n1)"
            printf 'aa_unconfined\t%s\n' "$(printf '%s\n' "$s" | sed -n 's/^\([0-9]*\) processes are unconfined but have a profile defined.*/\1/p' | head -n1)"
        else
            printf 'aa_enforce\t\naa_complain\t\naa_unconfined\t\n'
        fi
    } > "$C_DIR/mac.tsv"

    # --- Pare-feu
    {
        printf 'firewalld\t%s\n' "$( (systemctl is-active firewalld 2>/dev/null || true) | head -n1 | c_clean)"
        printf 'ufw_conf\t%s\n' "$(sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf 2>/dev/null | tr -d '"' | c_clean)"
        printf 'nftables_service\t%s\n' "$( (systemctl is-active nftables 2>/dev/null || true) | head -n1 | c_clean)"
        if [ "$(id -u)" = 0 ] && c_have nft; then printf 'nft_input_hooks\t%s\n' "$(nft list ruleset 2>/dev/null | grep -c 'hook input')"; else printf 'nft_input_hooks\t\n'; fi
        if [ "$(id -u)" = 0 ] && c_have iptables; then printf 'iptables_rules\t%s\n' "$(iptables -S 2>/dev/null | grep -c '^-A')"; else printf 'iptables_rules\t\n'; fi
    } > "$C_DIR/firewall.tsv"

    # --- Temps
    {
        printf 'ntp_synchronized\t%s\n' "$( (timedatectl show -p NTPSynchronized --value 2>/dev/null || true) | head -n1 | c_clean)"
    } > "$C_DIR/time.tsv"

    # --- Mises à jour : cache local uniquement, jamais rafraîchi
    {
        local method='' pending='' cache=0 last=0
        if c_have apt-get; then
            method=apt
            if out=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null); then
                pending=$(printf '%s\n' "$out" | grep '^Inst ' | grep -ciE 'security')
            fi
            cache=$(find /var/lib/apt/lists -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -n1 | cut -d. -f1)
            last=$(find /var/lib/dpkg/info -maxdepth 1 -name '*.list' -printf '%T@\n' 2>/dev/null | sort -n | tail -n1 | cut -d. -f1)
        elif c_have dnf; then
            method=dnf
            if [ "$(id -u)" = 0 ] && out=$(dnf -q -C updateinfo list --security --available 2>/dev/null); then
                pending=$(printf '%s\n' "$out" | grep -cE '^(FEDORA|RHSA|RLSA|ALSA|ELSA|CESA|[A-Z]+-[0-9]{4})')
            fi
            cache=$(find /var/cache/dnf -maxdepth 2 -name 'repomd.xml' -printf '%T@\n' 2>/dev/null | sort -n | tail -n1 | cut -d. -f1)
            last=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -n1)
        elif c_have zypper; then
            method=zypper
            if [ "$(id -u)" = 0 ] && out=$(zypper --non-interactive --no-refresh list-patches --category security 2>/dev/null); then
                pending=$(printf '%s\n' "$out" | grep -c '| needed')
            fi
            cache=$(find /var/cache/zypp/raw -maxdepth 3 -name 'repomd.xml' -printf '%T@\n' 2>/dev/null | sort -n | tail -n1 | cut -d. -f1)
            last=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -n1)
        elif c_have yum; then
            method=yum
            last=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -n1)
        fi
        printf 'method\t%s\npending_security\t%s\ncache_epoch\t%s\nlast_install_epoch\t%s\n' "$method" "$pending" "${cache:-0}" "${last:-0}"
    } > "$C_DIR/updates.tsv"
    : > "$C_DIR/repos.txt"
    for f in /etc/dnf/dnf.conf /etc/yum.conf /etc/yum.repos.d/*.repo /etc/zypp/repos.d/*.repo; do
        [ -r "$f" ] || continue
        awk -v F="$f" '/^\[/{sec=$0; en=1} /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*0/{en=0} /^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*0/{g[sec]=1; e[sec]=en} END{for (s in g) if (e[s]) print F " " s " gpgcheck=0"}' "$f" >> "$C_DIR/repos.txt"
    done
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources /etc/apt/apt.conf.d/*; do
        [ -r "$f" ] || continue
        grep -HiE '^[^#]*(trusted=yes|Trusted:[[:space:]]*yes|AllowUnauthenticated[[:space:]]+"?(true|1))' "$f" 2>/dev/null >> "$C_DIR/repos.txt"
    done
    printf '%s\n' "$( (update-crypto-policies --show 2>/dev/null || true) | head -n1 | c_clean)" > "$C_DIR/crypto.txt"

    # --- Docker (lecture seule) : démon, socket, groupe ; conteneurs seulement si le socket est accessible.
    if c_have docker || [ -d /etc/docker ] || [ -S /var/run/docker.sock ]; then
        local dk_t=''; c_have timeout && dk_t='timeout 20'
        {
            printf 'present\t1\n'
            printf 'group_members\t%s\n' "$(getent group docker 2>/dev/null | cut -d: -f4 | c_clean)"
            if [ -S /var/run/docker.sock ]; then
                printf 'sock_mode\t%s\nsock_uid\t%s\n' "$(stat -Lc %a /var/run/docker.sock 2>/dev/null)" "$(stat -Lc %u /var/run/docker.sock 2>/dev/null)"
            fi
            c_have systemctl && printf 'unit_exec\t%s\n' "$(systemctl cat docker.service 2>/dev/null | grep -E '^ExecStart=.' | tail -n1 | c_clean)"
            if c_have docker && $dk_t docker info >/dev/null 2>&1; then
                printf 'access\t1\nswarm\t%s\n' "$($dk_t docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null | c_clean)"
            else
                printf 'access\t0\n'
            fi
        } > "$C_DIR/docker.tsv"
        # daemon.json ne contient pas de secret (les identifiants des registres sont dans ~/.docker) : copié sur une ligne.
        [ -r /etc/docker/daemon.json ] && tr -d '\n\r\t' < /etc/docker/daemon.json > "$C_DIR/docker_daemon.txt"
        if grep -q '^access	1' "$C_DIR/docker.tsv"; then
            # nom|privilégié|utilisateur|réseau|sources montées
            $dk_t docker ps -q 2>/dev/null | while read -r id; do
                $dk_t docker inspect --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.Config.User}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}},{{end}}' "$id" 2>/dev/null
            done > "$C_DIR/docker_containers.tsv"
        fi
    fi

    # --- Manifeste : empreinte de chaque fichier de l'instantané
    ( cd "$C_DIR" && sha256sum -- *.tsv *.txt 2>/dev/null > manifest.sha256 )
    return 0
}

hsf_collect_stdout() {
    # Mode distant : collecte dans un dossier temporaire, envoie une archive tar sur la sortie standard,
    # puis supprime le dossier temporaire (seule écriture sur la cible).
    local lists=$1 quick=$2 tmp rc
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/hsf.XXXXXXXX") || { echo "mktemp impossible" >&2; return 1; }
    local IFS_SAVE=$IFS
    IFS='|' read -r l_sysctl l_pkgs l_mods l_svcs <<EOF
$lists
EOF
    IFS=$IFS_SAVE
    hsf_collect "$tmp/s" "$l_sysctl" "$l_pkgs" "$l_mods" "$l_svcs" "$quick"
    rc=$?
    tar -C "$tmp/s" -cf - . 2>/dev/null
    rm -rf "$tmp"
    return $rc
}

# =============================================================================================
# Outils communs
# =============================================================================================
say() { printf '%s\n' "$*" >&2; }
die() { say "ERREUR [$1] $2"; [ -n "${J_PATH:-}" ] && journal Error Run.Abort '' '' "[$1] $2" 'null'; exit 2; }
json_esc() {
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/}; s=${s//$'\t'/\\t}
    printf '"%s"' "$s"
}
# Remplacements entre guillemets : sous Bash 5.2 (patsub_replacement), un & nu reprendrait le motif trouvé.
html_esc() { local s=$1; s=${s//&/"&amp;"}; s=${s//</"&lt;"}; s=${s//>/"&gt;"}; s=${s//\"/"&quot;"}; printf '%s' "$s"; }
csv_esc() { local s=$1; s=${s//\"/\"\"}; s=${s//$'\n'/ }; printf '"%s"' "$s"; }
sha256_text() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
to_epoch() { date -u -d "$1" +%s 2>/dev/null; }
is_int() { [[ $1 =~ ^-?[0-9]+$ ]]; }
lower() { printf '%s' "${1,,}"; }

# --- Journal JSONL chaîné (même algorithme que la version Windows)
journal_start() { J_PATH=$1; J_RUN=$2; J_SEQ=0; J_PREV=$(printf '0%.0s' $(seq 1 64)); : > "$J_PATH"; }
journal() {
    # niveau événement hôte règle message données_json
    local level=$1 event=$2 host=$3 rule=$4 msg=$5 data=${6:-null}
    case "$level" in Warning) say "[Avertissement] $msg" ;; Error) say "[Erreur] $msg" ;; Debug) ;; *) say "[$level] $msg" ;; esac
    [ -z "${J_PATH:-}" ] && return 0
    J_SEQ=$((J_SEQ + 1))
    local ts body hash
    ts=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
    body="{\"Seq\":$J_SEQ,\"TimeUtc\":\"$ts\",\"Level\":$(json_esc "$level"),\"RunId\":$(json_esc "$J_RUN"),\"Event\":$(json_esc "$event"),\"Host\":$(json_esc "$host"),\"RuleId\":$(json_esc "$rule"),\"Message\":$(json_esc "$msg"),\"Data\":$data,\"Prev\":\"$J_PREV\"}"
    hash=$(sha256_text "$body")
    printf '%s,"Hash":"%s"}\n' "${body%\}}" "$hash" >> "$J_PATH"
    J_PREV=$hash
}
journal_verify() {
    local file=$1 prev seq=0 n=0 line body hash calc p s
    prev=$(printf '0%.0s' $(seq 1 64))
    while IFS= read -r line || [ -n "$line" ]; do
        [ -z "$line" ] && continue
        n=$((n + 1))
        if [[ ! $line =~ ^(.*),\"Hash\":\"([0-9a-f]{64})\"\}$ ]]; then echo "ALTÉRÉ ligne $n : ligne sans empreinte"; return 1; fi
        body="${BASH_REMATCH[1]}}"; hash=${BASH_REMATCH[2]}
        calc=$(sha256_text "$body")
        [ "$calc" = "$hash" ] || { echo "ALTÉRÉ ligne $n : empreinte incorrecte (ligne modifiée)"; return 1; }
        [[ $body =~ \"Prev\":\"([0-9a-f]{64})\" ]] && p=${BASH_REMATCH[1]} || p=''
        [ "$p" = "$prev" ] || { echo "ALTÉRÉ ligne $n : chaînage rompu (ligne supprimée, insérée ou déplacée)"; return 1; }
        [[ $body =~ ^\{\"Seq\":([0-9]+), ]] && s=${BASH_REMATCH[1]} || s=0
        seq=$((seq + 1))
        [ "$s" = "$seq" ] || { echo "ALTÉRÉ ligne $n : numéro de séquence inattendu"; return 1; }
        prev=$hash
    done < "$file"
    echo "Journal intègre : $n lignes."
    return 0
}

# =============================================================================================
# Catalogue
# =============================================================================================
declare -a R_ID R_CAT R_SEV R_EXC R_TITLE R_DESC R_FAM R_CHECK R_TOP R_TVAL R_REMED R_RISK R_REFS R_EXTRA
declare -A DOC_TITLE DOC_VERSION DOC_SOURCE DOC_URL
declare -a LC_OS LC_VER LC_EOS LC_NAME
RS=$'\x1e'; US=$'\x1f'
hsf_doc() { DOC_SOURCE[$1]=$2; DOC_TITLE[$1]=$3; DOC_VERSION[$1]=$4; DOC_URL[$1]=$6; }
hsf_lifecycle() { LC_OS+=("$1"); LC_VER+=("$2"); LC_EOS+=("$3"); LC_NAME+=("$4"); }
hsf_rule() {
    local i=${#R_ID[@]}
    R_ID[i]=$1; R_CAT[i]=$2; R_SEV[i]=$3; R_EXC[i]=$4; R_TITLE[i]=$5; R_DESC[i]=$6; R_FAM[i]=$7
    R_CHECK[i]=$8; R_TOP[i]=$9; R_TVAL[i]=${10}; R_REMED[i]=${11}; R_RISK[i]=${12}; R_REFS[i]=''
}
# Ajout de durcissement Ataraxie (hors référentiels) : évalué seulement au niveau Maximal.
hsf_extra() { R_EXTRA[$((${#R_ID[@]} - 1))]=1; }
hsf_ref() {
    local i=$((${#R_ID[@]} - 1)) rec
    rec="$1$US$2$US$3$US$4$US$5$US$6$US$7$US$8$US$9$US${10}"
    if [ -z "${R_REFS[i]}" ]; then R_REFS[i]=$rec; else R_REFS[i]="${R_REFS[i]}$RS$rec"; fi
}
declare -A CAT_LABEL
declare -a CAT_ORDER
hsf_category() { CAT_LABEL[$1]=$2; CAT_ORDER+=("$1"); }
catalog_categories() {
    # Catalogue sans libellés (version antérieure) : catégories déduites des règles.
    local c
    for c in "${R_CAT[@]}"; do [ -n "${CAT_LABEL[$c]+x}" ] || hsf_category "$c" "$c"; done
}

catalog_lists() {
    # Déduit du catalogue les listes à collecter : sysctl, paquets, modules, services.
    local c w sys='' pk='' md='' sv='sshd,ssh,auditd,rsyslog,syslog-ng,systemd-journald,systemd-journal-upload,chronyd,chrony,systemd-timesyncd,ntpd,ntp,ntpsec,firewalld,ufw,nftables,ctrl-alt-del.target'
    for c in "${R_CHECK[@]}"; do
        read -r -a w <<< "$c"
        case "${w[0]}" in
            sysctl) sys="$sys,$(IFS=,; echo "${w[*]:1}")" ;;
            pkgs_present) pk="$pk,${w[1]}" ;;
            modules) md="$md,${w[1]}" ;;
            svcs_active|ssh_guard) sv="$sv,${w[1]}" ;;
        esac
    done
    pk="$pk,audit,auditd,aide,chrony,rsyslog,firewalld,ufw,nftables,apparmor,selinux-policy"
    printf '%s|%s|%s|%s' "${sys#,}" "${pk#,}" "${md#,}" "${sv#,}"
}

# =============================================================================================
# Fiche de mission et dérogations (lues comme des données, jamais exécutées)
# =============================================================================================
declare -A M
mission_load() {
    M[CLIENT]='NonRenseigne'; M[MISSION_REFERENCE]='SansMission'; M[MANDATE]=''; M[START_DATE]=''; M[END_DATE]=''
    M[AUTHORIZED_PROFILE]='standard'; M[AUTHORIZATION_PRIVILEGED]=''; M[SCOPE_HOSTS]='*'; M[REFERENTIALS]='ANSSI,CIS,STIG'
    M[ANSSI_LEVEL]='intermediaire'; M[CIS_LEVEL]='1'; M[HOST_ROLE]='auto'; M[MAX_DAYS_SINCE_UPDATE]='45'
    M[TRUSTED_HOSTS]=''; M[PAW_ENFORCEMENT]='warn'; M[EXCEPTIONS_FILE]=''; M[ROUTER_HOSTS]=''; M[WORKSTATION_HOSTS]=''
    M[LOADED]=0; M[PATH]=''
    local file=$1 line key val
    [ -z "$file" ] && return 0
    [ -r "$file" ] || die HSF.CONF.010 "Fiche de mission introuvable : $file"
    while IFS= read -r line || [ -n "$line" ]; do
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || die HSF.CONF.011 "Ligne invalide dans la fiche de mission : $line"
        key=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}
        val=${val%%[[:space:]]#*}; val=${val%\"}; val=${val#\"}; val=${val%\'}; val=${val#\'}
        M[$key]=$val
    done < "$file"
    local k
    for k in CLIENT MISSION_REFERENCE START_DATE END_DATE; do
        [ -n "${M[$k]}" ] || die HSF.CONF.011 "Fiche de mission incomplète : $k manquant"
    done
    for k in START_DATE END_DATE; do
        [[ ${M[$k]} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && to_epoch "${M[$k]}" >/dev/null || die HSF.CONF.012 "Date $k invalide (AAAA-MM-JJ)"
    done
    M[AUTHORIZED_PROFILE]=$(lower "${M[AUTHORIZED_PROFILE]}"); M[ANSSI_LEVEL]=$(lower "${M[ANSSI_LEVEL]}")
    [[ ${M[AUTHORIZED_PROFILE]} =~ ^(standard|privileged)$ ]] || die HSF.CONF.013 "AUTHORIZED_PROFILE : standard ou privileged"
    [[ ${M[ANSSI_LEVEL]} =~ ^(minimal|intermediaire|renforce|eleve)$ ]] || die HSF.CONF.015 "ANSSI_LEVEL : minimal, intermediaire, renforce ou eleve"
    [[ ${M[CIS_LEVEL]} =~ ^[12]$ ]] || die HSF.CONF.016 "CIS_LEVEL : 1 ou 2"
    M[HOST_ROLE]=$(lower "${M[HOST_ROLE]}")
    [[ ${M[HOST_ROLE]} =~ ^(auto|server|workstation)$ ]] || die HSF.CONF.018 "HOST_ROLE : auto, server ou workstation"
    is_int "${M[MAX_DAYS_SINCE_UPDATE]}" || die HSF.CONF.017 "MAX_DAYS_SINCE_UPDATE doit être un entier"
    M[LOADED]=1; M[PATH]=$(readlink -f "$file")
}

declare -a X_RULE X_SCOPE X_JUST X_OWNER X_APPR X_CREATED X_EXPIRES X_TICKET
declare -a X_REJECTED
exceptions_load() {
    local file=$1 line n=0 rule scope just owner appr created expires ticket ce ee
    [ -z "$file" ] && return 0
    [ -r "$file" ] || die HSF.CONF.020 "Fichier de dérogations introuvable : $file"
    while IFS= read -r line || [ -n "$line" ]; do
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        n=$((n + 1))
        IFS='|' read -r rule scope just owner appr created expires ticket <<< "$line"
        # Problèmes séparés par « ; », libellés identiques à ceux de l'outil Windows.
        local problems='' v k
        for v in rule:RuleId scope:Scope just:Justification owner:Owner appr:ApprovedBy created:Created expires:Expires; do
            k=${v#*:}; v=${v%%:*}
            [ -n "${!v// /}" ] || problems="${problems:+$problems;}$k manquant"
        done
        ce=$(to_epoch "$created"); ee=$(to_epoch "$expires")
        if [ -z "$problems" ]; then
            [ -n "$ce" ] || problems="Created invalide"
            [ -n "$ee" ] || problems="${problems:+$problems;}Expires invalide"
        fi
        [ -z "$problems" ] && [ $(( (ee - ce) / 86400 )) -gt 366 ] && problems="durée supérieure à 12 mois"
        if [ -n "$problems" ]; then X_REJECTED+=("$rule|$problems"); continue; fi
        X_RULE+=("$rule"); X_SCOPE+=("$scope"); X_JUST+=("$just"); X_OWNER+=("$owner"); X_APPR+=("$appr")
        X_CREATED+=("$created"); X_EXPIRES+=("$expires"); X_TICKET+=("$ticket")
    done < "$file"
}

match_any() {
    # match_any valeur "motif1,motif2" : vrai si la valeur correspond à un motif générique.
    # Liste découpée par read (et non par expansion) : un motif comme « srv-* » n'est jamais
    # remplacé par les noms de fichiers du dossier courant.
    local value=$1 pat
    local -a pats=()
    IFS=',' read -r -a pats <<< "$2"
    for pat in "${pats[@]+"${pats[@]}"}"; do
        pat=${pat// /}
        [ -z "$pat" ] && continue
        # shellcheck disable=SC2053
        [[ $value == $pat ]] && return 0
    done
    return 1
}

# =============================================================================================
# Sélection des contrôles : catégories, règles nommées, exclusions, sévérité minimale
# =============================================================================================
# La sélection restreint l'évaluation, jamais la collecte : l'instantané reste complet et peut être
# réévalué hors ligne avec une autre sélection.
declare -a SEL_IDX
declare -A SEV_RANK=([Critical]=0 [High]=1 [Medium]=2 [Low]=3 [Info]=4)
SEL_CATS=''; SEL_RULES=''; SEL_EXCL=''; SEL_MINSEV='Info'
SF_REF=''; SF_CATS=''; SF_RULES=''; SF_EXCL=''; SF_MINSEV=''; SF_LEVEL=''

list_norm() {
    # « ssh; acc , ssh » → « SSH,ACC » : majuscules, sans espaces ni doublons.
    local s=${1^^} out='' x
    local -a parts=()
    s=${s//;/,}; s=${s// /}
    IFS=',' read -r -a parts <<< "$s"
    for x in "${parts[@]+"${parts[@]}"}"; do
        [ -z "$x" ] && continue
        [[ ",$out," == *",$x,"* ]] || out+="${out:+,}$x"
    done
    printf '%s' "$out"
}
rule_pats_norm() {
    # Identifiants courts admis : « SSH-001 » ou « SSH-* » deviennent « HSF-L-SSH-001 », « HSF-L-SSH-* ».
    local out='' p
    local -a parts=()
    IFS=',' read -r -a parts <<< "$(list_norm "$1")"
    for p in "${parts[@]+"${parts[@]}"}"; do
        [[ $p == HSF-* ]] || p="HSF-L-$p"
        out+="${out:+,}$p"
    done
    printf '%s' "$out"
}
level_apply() {
    # Niveau de sécurité : règle les niveaux ANSSI et CIS ; « essentiel » ne garde que High et Critical,
    # sauf si une sévérité minimale a été choisie explicitement.
    case "$level" in
        '') return 0 ;;
        essentiel) M[ANSSI_LEVEL]=minimal; M[CIS_LEVEL]=1; [ "$minsev_set" = 1 ] || [ -n "$minsev" ] || minsev=High ;;
        standard) M[ANSSI_LEVEL]=intermediaire; M[CIS_LEVEL]=1 ;;
        renforce) M[ANSSI_LEVEL]=renforce; M[CIS_LEVEL]=2 ;;
        eleve|maximal) M[ANSSI_LEVEL]=eleve; M[CIS_LEVEL]=2 ;;
        *) die HSF.CONF.037 "Niveau inconnu : $level (essentiel, standard, renforce, eleve ou maximal)" ;;
    esac
}
sev_norm() {
    case "${1,,}" in
        critical|critique) echo Critical ;; high|haute|elevee) echo High ;; medium|moyenne) echo Medium ;;
        low|faible|basse) echo Low ;; info|toutes|all|'') echo Info ;; *) return 1 ;;
    esac
}
json_list() {
    # « a,b » → ["a","b"]
    local out='' x
    local -a parts=()
    IFS=',' read -r -a parts <<< "$1"
    for x in "${parts[@]+"${parts[@]}"}"; do [ -n "$x" ] && out+="${out:+,}$(json_esc "$x")"; done
    printf '[%s]' "$out"
}

selection_load() {
    # Fichier de sélection : CLÉ="valeur", lu comme une donnée (jamais exécuté).
    local file=$1 line key val
    [ -r "$file" ] || die HSF.CONF.030 "Fichier de sélection introuvable : $file"
    while IFS= read -r line || [ -n "$line" ]; do
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || die HSF.CONF.031 "Ligne invalide dans le fichier de sélection : $line"
        key=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}
        val=${val%%[[:space:]]#*}; val=${val%\"}; val=${val#\"}; val=${val%\'}; val=${val#\'}
        case "$key" in
            REFERENTIALS) SF_REF=$val ;;
            CATEGORIES) SF_CATS=$val ;;
            RULES) SF_RULES=$val ;;
            EXCLUDE_RULES) SF_EXCL=$val ;;
            MIN_SEVERITY) SF_MINSEV=$val ;;
            LEVEL) SF_LEVEL=$val ;;
            *) die HSF.CONF.031 "Clé inconnue dans le fichier de sélection : $key" ;;
        esac
    done < "$file"
}

selection_resolve() {
    # selection_resolve catégories règles exclusions sévérité → SEL_IDX (indices des règles retenues).
    # Règles retenues : catégories choisies (toutes si ni catégorie ni règle nommée), filtrées par la
    # sévérité minimale ; plus les règles nommées, quelle que soit leur sévérité ; moins les exclusions.
    local c p i ok inc minr
    local -a arr=()
    SEL_CATS=$(list_norm "$1"); SEL_RULES=$(rule_pats_norm "$2"); SEL_EXCL=$(rule_pats_norm "$3")
    SEL_MINSEV=$(sev_norm "$4") || die HSF.CONF.034 "Sévérité minimale inconnue : $4 (Critical, High, Medium, Low ou Info)"
    IFS=',' read -r -a arr <<< "$SEL_CATS"
    for c in "${arr[@]+"${arr[@]}"}"; do
        [ -n "${CAT_LABEL[$c]+x}" ] || die HSF.CONF.032 "Catégorie inconnue : $c (catégories : ${CAT_ORDER[*]})"
    done
    IFS=',' read -r -a arr <<< "$SEL_RULES,$SEL_EXCL"
    for p in "${arr[@]+"${arr[@]}"}"; do
        [ -z "$p" ] && continue
        ok=0
        # shellcheck disable=SC2053
        for i in "${!R_ID[@]}"; do [[ ${R_ID[i]} == $p ]] && { ok=1; break; }; done
        [ "$ok" = 1 ] || die HSF.CONF.033 "Aucune règle ne correspond à : $p"
    done
    minr=${SEV_RANK[$SEL_MINSEV]}
    SEL_IDX=()
    for i in "${!R_ID[@]}"; do
        inc=0
        if [ -z "$SEL_CATS" ] && [ -z "$SEL_RULES" ]; then inc=1
        elif [ -n "$SEL_CATS" ] && match_any "${R_CAT[i]}" "$SEL_CATS"; then inc=1
        fi
        [ "$inc" = 1 ] && [ "${SEV_RANK[${R_SEV[i]}]:-4}" -gt "$minr" ] && inc=0
        [ -n "$SEL_RULES" ] && match_any "${R_ID[i]}" "$SEL_RULES" && inc=1
        [ -n "$SEL_EXCL" ] && match_any "${R_ID[i]}" "$SEL_EXCL" && inc=0
        [ "$inc" = 1 ] && SEL_IDX+=("$i")
    done
    [ ${#SEL_IDX[@]} -gt 0 ] || die HSF.CONF.036 "Aucune règle ne correspond à la sélection"
}
selection_partial() { [ ${#SEL_IDX[@]} -lt ${#R_ID[@]} ]; }
selection_desc() {
    # Description lisible de la sélection, reprise dans les avertissements et le rapport.
    if ! selection_partial; then printf 'toutes les règles'; return; fi
    local d=''
    [ -n "$SEL_CATS" ] && d="catégories ${SEL_CATS//,/, }"
    [ -z "$SEL_CATS" ] && [ -z "$SEL_RULES" ] && d='toutes les catégories'
    case "$SEL_MINSEV" in Info) ;; Critical) d+="${d:+ ; }sévérité Critical seulement" ;; *) d+="${d:+ ; }sévérité $SEL_MINSEV ou plus" ;; esac
    [ -n "$SEL_RULES" ] && d+="${d:+ ; }règles nommées ${SEL_RULES//,/, }"
    [ -n "$SEL_EXCL" ] && d+="${d:+ ; }exclues ${SEL_EXCL//,/, }"
    printf '%s' "$d"
}
selection_json() {
    printf '{"Origin":%s,"Partial":%s,"SelectedRules":%d,"CatalogRules":%d,"Categories":%s,"IncludeRules":%s,"ExcludeRules":%s,"MinimumSeverity":%s,"Description":%s}' \
        "$(json_esc "$1")" "$(selection_partial && echo true || echo false)" "${#SEL_IDX[@]}" "${#R_ID[@]}" \
        "$(json_list "$SEL_CATS")" "$(json_list "$SEL_RULES")" "$(json_list "$SEL_EXCL")" "$(json_esc "$SEL_MINSEV")" "$(json_esc "$(selection_desc)")"
}
selection_save() {
    # selection_save fichier référentiels : enregistre la sélection pour la réutiliser (--selection).
    local file=$1
    {
        printf '# Ataraxie %s - sélection de contrôles (Linux), enregistrée le %s par %s.\n' "$HSF_VERSION" "$(date '+%Y-%m-%d %H:%M')" "$(id -un 2>/dev/null)"
        printf '# Réutilisation : hsf-linux-audit.sh --selection %s [autres options]\n' "$(basename "$file")"
        printf '# %d règles sur %d : %s\n' "${#SEL_IDX[@]}" "${#R_ID[@]}" "$(selection_desc)"
        printf 'REFERENTIALS="%s"\nCATEGORIES="%s"\nRULES="%s"\nEXCLUDE_RULES="%s"\nMIN_SEVERITY="%s"\n' "$2" "$SEL_CATS" "$SEL_RULES" "$SEL_EXCL" "$SEL_MINSEV"
    } > "$file" || die HSF.CORE.014 "Écriture impossible : $file"
}

# =============================================================================================
# Chargement d'un instantané
# =============================================================================================
declare -A F S SSHD LD PKG SVCE SVCA MODL MODD FW TIM LOGS MAC GRUB UPD PERM_MODE PERM_UID ERR DK
load_kv() {
    # load_kv fichier nom_tableau : clé<TAB>valeur
    local file=$1 k v
    local -n arr=$2
    arr=()
    [ -r "$file" ] || return 1
    while IFS=$'\t' read -r k v || [ -n "$k" ]; do [ -n "$k" ] && arr[$k]=$v; done < "$file"
    return 0
}
snapshot_load() {
    SNAP=$1
    load_kv "$SNAP/facts.tsv" F; load_kv "$SNAP/sysctl.tsv" S; load_kv "$SNAP/sshd.tsv" SSHD
    load_kv "$SNAP/logindefs.tsv" LD; load_kv "$SNAP/packages.tsv" PKG; load_kv "$SNAP/firewall.tsv" FW
    load_kv "$SNAP/time.tsv" TIM; load_kv "$SNAP/logs.tsv" LOGS; load_kv "$SNAP/mac.tsv" MAC
    load_kv "$SNAP/grub.tsv" GRUB; load_kv "$SNAP/updates.tsv" UPD; load_kv "$SNAP/errors.tsv" ERR
    load_kv "$SNAP/docker.tsv" DK
    SVCE=(); SVCA=(); MODL=(); MODD=(); PERM_MODE=(); PERM_UID=()
    local a b c d
    if [ -r "$SNAP/services.tsv" ]; then while IFS=$'\t' read -r a b c; do [ -n "$a" ] && { SVCE[$a]=$b; SVCA[$a]=$c; }; done < "$SNAP/services.tsv"; fi
    if [ -r "$SNAP/modules.tsv" ]; then while IFS=$'\t' read -r a b c d; do [ -n "$a" ] && { MODL[$a]=$b; MODD[$a]=$c; }; done < "$SNAP/modules.tsv"; fi
    if [ -r "$SNAP/perms.tsv" ]; then while IFS=$'\t' read -r a b c d; do [ -n "$a" ] && { PERM_MODE[$a]=$b; PERM_UID[$a]=$c; }; done < "$SNAP/perms.tsv"; fi
    # Famille, clé de distribution (pour les numéros CIS et STIG), rôle et tier
    local id=${F[os_id]:-} like=${F[os_id_like]:-} ver=${F[os_version_id]:-} major
    major=${ver%%.*}
    H_FAMILY=autre
    case " $id $like " in
        *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*|*" amzn "*) H_FAMILY=rhel ;;
        *" debian "*|*" ubuntu "*) H_FAMILY=debian ;;
        *" sles "*|*" suse "*|*" opensuse"*) H_FAMILY=suse ;;
    esac
    H_DISTRO=''
    case "$id" in
        ubuntu) H_DISTRO="ubuntu${ver//./}" ;;
        debian) H_DISTRO="debian$major" ;;
        rhel|rocky|almalinux|ol|centos) H_DISTRO="rhel$major" ;;
        sles|sled) H_DISTRO="sle$major" ;;
    esac
    H_NAME=${F[hostname]:-inconnu}
    # Ordre : rôle déclaré (option ou réponse), fiche de mission, détection, serveur par défaut.
    if [ -n "${ROLE_OPT:-}" ]; then H_ROLE=$ROLE_OPT; H_ROLE_ORIGIN=$ROLE_OPT_ORIGIN
    elif match_any "$H_NAME" "${M[WORKSTATION_HOSTS]}"; then H_ROLE=workstation; H_ROLE_ORIGIN='Fiche de mission (WORKSTATION_HOSTS)'
    elif [ "${M[HOST_ROLE]}" != auto ]; then H_ROLE=${M[HOST_ROLE]}; H_ROLE_ORIGIN='Fiche de mission (HOST_ROLE)'
    elif [ "${F[graphical]:-}" = 1 ]; then H_ROLE=workstation; H_ROLE_ORIGIN="Détection : environnement graphique (${F[graphical_source]:-inconnu})"
    elif [ "${F[graphical]:-}" = 0 ]; then H_ROLE=server; H_ROLE_ORIGIN='Détection : aucun environnement graphique'
    else H_ROLE=server; H_ROLE_ORIGIN="Par défaut : instantané sans information sur l'environnement graphique"; fi
    H_ROOT=0; [ "${F[uid]:-1}" = 0 ] && H_ROOT=1
}

# =============================================================================================
# Observations : chaque contrôle positionne O_STATE (ok, ne, na), O_VALUE, O_TEXT, O_ORIGIN, O_CAUSE
# et éventuellement O_VALUES (plusieurs valeurs qui doivent toutes satisfaire l'attendu).
# =============================================================================================
# Valeur d'une clé de premier niveau de daemon.json (true, false, nombre ou "texte"), vide si absente.
dk_json() { printf '%s' "$1" | sed -nE "s/.*\"$2\"[[:space:]]*:[[:space:]]*(true|false|-?[0-9]+|\"[^\"]*\").*/\1/p" | head -n1; }
obs_reset() { O_STATE=ok; O_VALUE=''; O_TEXT=''; O_ORIGIN=''; O_CAUSE=''; O_VALUES=(); }
ne() { O_STATE=ne; O_CAUSE=$1; }
na() { O_STATE=na; O_CAUSE=$1; }
svc_known() {
    # L'état des services n'a de sens que si systemd est le gestionnaire actif lors de la collecte.
    if [ "${F[init]:-}" != systemd ] || [ -n "${ERR[services]:-}" ]; then ne "État des services inconnu : systemd non actif lors de la collecte"; return 1; fi
    return 0
}
need_root() { [ "$H_ROOT" = 1 ] || { ne "Nécessite le profil Privilégié (root)"; return 1; }; }
snapfile() { [ -r "$SNAP/$1" ]; }

pam_lines() { awk -v sec="$1" '/^### /{cur=$2; next} (sec=="" || cur ~ sec) {print}' "$SNAP/pam.txt" 2>/dev/null; }
sshd_get() {
    local k=$1 v=${SSHD[$1]:-}
    if [ -n "$v" ]; then printf '%s' "$v"; return; fi
    # Valeurs par défaut d'OpenSSH quand la configuration est lue dans les fichiers.
    case "$k" in
        permitrootlogin) echo prohibit-password ;; permitemptypasswords) echo no ;; maxauthtries) echo 6 ;;
        hostbasedauthentication) echo no ;; ignorerhosts) echo yes ;; x11forwarding) echo no ;; loglevel) echo INFO ;;
        clientaliveinterval) echo 0 ;; clientalivecountmax) echo 3 ;; logingracetime) echo 120 ;; permituserenvironment) echo no ;;
        banner) echo none ;; passwordauthentication) echo yes ;; *) echo '' ;;
    esac
}
sshd_ready() {
    local st
    st=$(cat "$SNAP/sshd_state.txt" 2>/dev/null)
    case "$st" in
        absent) na "Serveur OpenSSH absent"; return 1 ;;
        unreadable) ne "Configuration SSH illisible : nécessite le profil Privilégié (root)"; return 1 ;;
        effective) O_ORIGIN='sshd -T (configuration effective)' ;;
        parsed) O_ORIGIN='fichiers sshd_config (premier paramètre trouvé, défauts OpenSSH sinon)' ;;
        *) ne "Configuration SSH non collectée"; return 1 ;;
    esac
    return 0
}
duration_s() {
    # Convertit une durée sshd (60, 2m, 1h30m) en secondes.
    local v=$1 total=0 n u
    if is_int "$v"; then echo "$v"; return; fi
    while [[ $v =~ ^([0-9]+)([smhdwSMHDW])(.*)$ ]]; do
        n=${BASH_REMATCH[1]}; u=${BASH_REMATCH[2],,}; v=${BASH_REMATCH[3]}
        case $u in s) total=$((total + n)) ;; m) total=$((total + n * 60)) ;; h) total=$((total + n * 3600)) ;; d) total=$((total + n * 86400)) ;; w) total=$((total + n * 604800)) ;; esac
    done
    echo "$total"
}

observe() {
    local -a w
    read -r -a w <<< "$1"
    local t=${w[0]} k v n i list cnt f
    obs_reset
    case "$t" in
        sysctl)
            snapfile sysctl.tsv || { ne "Paramètres noyau non collectés"; return; }
            O_ORIGIN='/proc/sys'
            for k in "${w[@]:1}"; do
                v=${S[$k]-__nc__}
                [ "$v" = "__nc__" ] && { ne "Paramètre $k non collecté (catalogue plus récent que l'instantané)"; return; }
                if [ "$v" = "__absent__" ] && [[ $k == net.ipv6.* ]]; then O_TEXT+="${O_TEXT:+ ; }$k : IPv6 désactivé"; continue; fi
                [ "$v" = "__absent__" ] && v=''
                O_VALUES+=("$v"); O_TEXT+="${O_TEXT:+ ; }$k = ${v:-absent}"
            done
            [ ${#O_VALUES[@]} -eq 0 ] && na "IPv6 désactivé sur l'hôte" ;;
        sshd)
            sshd_ready || return
            v=$(sshd_get "${w[1]}"); O_VALUE=$v; O_TEXT="${w[1]} = ${v:-non défini}" ;;
        sshd_idle)
            sshd_ready || return
            local iv cm
            iv=$(duration_s "$(sshd_get clientaliveinterval)"); cm=$(sshd_get clientalivecountmax)
            is_int "$cm" || cm=3
            if [ "${iv:-0}" -gt 0 ]; then O_VALUE=$((iv * cm)); else O_VALUE=0; fi
            O_TEXT="ClientAliveInterval = $iv s, ClientAliveCountMax = $cm, soit $O_VALUE s (0 : jamais)" ;;
        sshd_weak)
            sshd_ready || return
            v=$(sshd_get "${w[1]}"); list=${w[2]}
            if [ -z "$v" ]; then O_VALUE=0; O_TEXT="${w[1]} non défini : liste par défaut d'OpenSSH (sans algorithme faible depuis OpenSSH 7.4)"; return; fi
            cnt=0; local bad=''
            for i in ${v//,/ }; do i=${i#+}; i=${i#-}; i=${i#^}; match_any "$i" "$list" && { cnt=$((cnt + 1)); bad+="${bad:+, }$i"; }; done
            O_VALUE=$cnt; O_TEXT="${w[1]} : ${bad:-aucun algorithme faible}" ;;
        sshd_access)
            sshd_ready || return
            n=0; for k in allowusers allowgroups denyusers denygroups; do [ -n "${SSHD[$k]:-}" ] && { n=1; O_TEXT+="${O_TEXT:+ ; }$k ${SSHD[$k]}"; }; done
            O_VALUE=$n; [ -z "$O_TEXT" ] && O_TEXT='Aucune directive AllowUsers, AllowGroups, DenyUsers ou DenyGroups' ;;
        logindefs)
            snapfile logindefs.tsv || { ne "/etc/login.defs non collecté"; return; }
            v=${LD[${w[1]}]:-}; O_ORIGIN='/etc/login.defs'
            if [ -z "$v" ]; then
                case "${w[1]}" in PASS_MAX_DAYS) v=99999 ;; UMASK) v=022 ;; ENCRYPT_METHOD) v=DES ;; esac
                O_ORIGIN='défaut de shadow-utils (non défini)'
            fi
            O_VALUE=$v; O_TEXT="${w[1]} = $v" ;;
        pam_minlen)
            snapfile pam.txt || { ne "PAM non collecté"; return; }
            local line minlen=''
            line=$(pam_lines 'password|system-auth|common-password' | grep -E 'pam_(pwquality|cracklib)\.so' | head -n1)
            if [ -z "$line" ]; then O_VALUE=''; O_TEXT='pam_pwquality absent de la pile PAM'; O_ORIGIN='PAM'; return; fi
            [[ $line =~ minlen=([0-9]+) ]] && minlen=${BASH_REMATCH[1]} && O_ORIGIN='ligne PAM'
            if [ -z "$minlen" ]; then minlen=$(sed -nE 's/^[[:space:]]*minlen[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$SNAP/pwquality.txt" 2>/dev/null | tail -n1); O_ORIGIN='pwquality.conf'; fi
            [ -z "$minlen" ] && { minlen=8; O_ORIGIN='défaut pam_pwquality'; }
            O_VALUE=$minlen; O_TEXT="minlen = $minlen" ;;
        pam_faillock_deny)
            snapfile pam.txt || { ne "PAM non collecté"; return; }
            local line deny=''
            line=$(pam_lines 'auth|system-auth|common-auth' | grep -E 'pam_(faillock|tally2)\.so' | head -n1)
            if [ -z "$line" ]; then O_VALUE=0; O_TEXT='pam_faillock absent : aucun verrouillage'; O_ORIGIN='PAM'; return; fi
            [[ $line =~ deny=([0-9]+) ]] && deny=${BASH_REMATCH[1]} && O_ORIGIN='ligne PAM'
            if [ -z "$deny" ]; then deny=$(sed -nE 's/^[[:space:]]*deny[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$SNAP/faillock.txt" 2>/dev/null | tail -n1); O_ORIGIN='faillock.conf'; fi
            [ -z "$deny" ] && { deny=3; O_ORIGIN='défaut pam_faillock'; }
            O_VALUE=$deny; O_TEXT="deny = $deny" ;;
        uid0_others)
            snapfile accounts.tsv || { ne "Comptes non collectés"; return; }
            list=$(awk -F'\t' '$2=="0" && $1!="root" {print $1}' "$SNAP/accounts.tsv" | paste -sd, -)
            O_VALUE=$(awk -F'\t' '$2=="0" && $1!="root"' "$SNAP/accounts.tsv" | wc -l); O_TEXT="${list:-aucun}"; O_ORIGIN='/etc/passwd' ;;
        shadow_empty)
            snapfile accounts.tsv || { ne "Comptes non collectés"; return; }
            grep -q $'\tunreadable$' "$SNAP/accounts.tsv" && { ne "Nécessite le profil Privilégié (/etc/shadow)"; return; }
            list=$(awk -F'\t' '$5=="empty" {print $1}' "$SNAP/accounts.tsv" | paste -sd, -)
            O_VALUE=$(awk -F'\t' '$5=="empty"' "$SNAP/accounts.tsv" | wc -l); O_TEXT="${list:-aucun}"; O_ORIGIN='/etc/shadow (état seulement)' ;;
        syslogin_shell)
            snapfile accounts.tsv || { ne "Comptes non collectés"; return; }
            local umin=${F[uid_min]:-1000}
            list=$(awk -F'\t' -v m="$umin" '$2+0<m && $1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" && $4 !~ /(nologin|false)$/ && $4!="" {print $1}' "$SNAP/accounts.tsv" | paste -sd, -)
            O_VALUE=$( [ -z "$list" ] && echo 0 || echo "$list" | tr ',' '\n' | wc -l); O_TEXT="${list:-aucun}"; O_ORIGIN='/etc/passwd' ;;
        tmout)
            snapfile tmout.txt || { ne "Profils shell non collectés"; return; }
            v=$(sort -n "$SNAP/tmout.txt" 2>/dev/null | head -n1)
            O_VALUE=${v:-0}; O_TEXT="TMOUT = ${v:-non défini}"; O_ORIGIN='/etc/profile, /etc/profile.d' ;;
        su_wheel)
            snapfile pam.txt || { ne "PAM non collecté"; return; }
            if pam_lines '/etc/pam.d/su$' | grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so.*use_uid'; then O_VALUE=1; O_TEXT='pam_wheel.so use_uid présent'; else O_VALUE=0; O_TEXT='pam_wheel.so absent ou sans use_uid'; fi
            O_ORIGIN='/etc/pam.d/su' ;;
        sudo_default|sudo_count|sudo_anssi|sudo_timeout)
            snapfile sudoers.txt || { ne "Nécessite le profil Privilégié (/etc/sudoers)"; return; }
            O_ORIGIN='/etc/sudoers, /etc/sudoers.d'
            local body
            body=$(grep -v '^###' "$SNAP/sudoers.txt")
            case "$t" in
                sudo_default)
                    if printf '%s\n' "$body" | grep -Eq "^[[:space:]]*Defaults([:@!>][^[:space:]]+)?[[:space:]].*\b${w[1]}\b"; then O_VALUE=1; O_TEXT="Defaults ${w[1]} présent"; else O_VALUE=0; O_TEXT="Defaults ${w[1]} absent"; fi ;;
                sudo_count)
                    O_VALUE=$(printf '%s\n' "$body" | grep -cF -- "${w[1]}"); O_TEXT="${O_VALUE} occurrence(s) de ${w[1]}" ;;
                sudo_anssi)
                    local miss='' d
                    for d in noexec requiretty use_pty 'umask=0077' ignore_dot env_reset; do
                        printf '%s\n' "$body" | grep -Eq "^[[:space:]]*Defaults.*\b${d}\b" || miss+="${miss:+, }$d"
                    done
                    O_VALUE=$( [ -z "$miss" ] && echo 0 || echo "$miss" | tr ',' '\n' | wc -l); O_TEXT="Directives manquantes : ${miss:-aucune}" ;;
                sudo_timeout)
                    v=$(printf '%s\n' "$body" | sed -nE 's/.*timestamp_timeout[[:space:]]*=[[:space:]]*(-?[0-9]+).*/\1/p' | sort -n | head -n1)
                    O_VALUE=${v:-15}; O_TEXT="timestamp_timeout = ${v:-15 (défaut)}" ;;
            esac ;;
        coredump)
            snapfile limits.txt || { ne "Limites non collectées"; return; }
            local l=0 st=0
            grep -Eq '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' "$SNAP/limits.txt" && l=1
            grep -Eiq '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*none' "$SNAP/coredump.txt" 2>/dev/null && st=1
            O_VALUE=$(( l | st )); O_TEXT="limite hard core 0 : $l ; systemd-coredump Storage=none : $st"; O_ORIGIN='limits.conf, coredump.conf' ;;
        firewall)
            snapfile firewall.tsv || { ne "Pare-feu non collecté"; return; }
            local fwd=${FW[firewalld]:-} ufw=${FW[ufw_conf]:-} nfs=${FW[nftables_service]:-} nh=${FW[nft_input_hooks]:-} ipt=${FW[iptables_rules]:-}
            O_VALUE=0
            [ "$fwd" = active ] && O_VALUE=1
            [ "$(lower "$ufw")" = yes ] && O_VALUE=1
            [ "$nfs" = active ] && O_VALUE=1
            is_int "$nh" && [ "$nh" -gt 0 ] && O_VALUE=1
            is_int "$ipt" && [ "$ipt" -gt 0 ] && O_VALUE=1
            O_TEXT="firewalld=${fwd:-?} ; ufw=${ufw:-?} ; nftables=${nfs:-?} ; chaînes input nft=${nh:-non lu} ; règles iptables=${ipt:-non lu}"; O_ORIGIN='services et règles chargées'
            if [ "$O_VALUE" = 0 ] && [ "$H_ROOT" = 0 ]; then ne "Aucun service pare-feu actif ; règles nftables et iptables non lisibles sans le profil Privilégié"; fi ;;
        timesync)
            svc_known || return
            local act='' s2
            for s2 in chronyd chrony systemd-timesyncd ntpd ntp ntpsec; do [ "${SVCA[$s2]:-}" = active ] && act+="${act:+, }$s2"; done
            v=${TIM[ntp_synchronized]:-}
            O_VALUE=0; { [ -n "$act" ] && [ "$v" != no ]; } && O_VALUE=1
            O_TEXT="service actif : ${act:-aucun} ; horloge synchronisée : ${v:-inconnu}"; O_ORIGIN='systemctl, timedatectl' ;;
        ctrlaltdel)
            svc_known || return
            v=${SVCE[ctrl-alt-del.target]:-}
            [ -z "$v" ] && { ne "État de ctrl-alt-del.target non collecté"; return; }
            O_VALUE=0; [ "$v" = masked ] && O_VALUE=1; O_TEXT="ctrl-alt-del.target : $v"; O_ORIGIN='systemctl' ;;
        auditd_active)
            svc_known || return
            v=${SVCA[auditd]:-}
            O_VALUE=0; [ "$v" = active ] && O_VALUE=1; O_TEXT="auditd : ${v:-absent}"; O_ORIGIN='systemctl' ;;
        cmdline|cmdline_num)
            snapfile cmdline.txt || { ne "Ligne de commande du noyau non collectée"; return; }
            v=$(tr ' ' '\n' < "$SNAP/cmdline.txt" | sed -n "s/^${w[1]}=//p" | tail -n1)
            O_ORIGIN='/proc/cmdline'
            if [ "$t" = cmdline ]; then O_VALUE=0; [ "$v" = "${w[2]}" ] && O_VALUE=1; O_TEXT="${w[1]}=${v:-absent}"
            else O_VALUE=${v:-0}; O_TEXT="${w[1]}=${v:-absent}"; fi ;;
        audit_watch)
            snapfile audit_rules.txt || { ne "Règles d'audit non collectées"; return; }
            [ "$H_ROOT" = 1 ] || [ -s "$SNAP/audit_rules.txt" ] || { ne "Nécessite le profil Privilégié (auditctl)"; return; }
            local miss='' p
            for p in ${w[1]//,/ }; do
                grep -Eq -- "(-w[[:space:]]+${p}([[:space:]]|/?$)|-F[[:space:]]+(path|dir)=${p}([[:space:]]|/?$))" "$SNAP/audit_rules.txt" || miss+="${miss:+, }$p"
            done
            O_VALUE=$( [ -z "$miss" ] && echo 0 || echo "$miss" | tr ',' '\n' | wc -l); O_TEXT="Fichiers non surveillés : ${miss:-aucun}"
            O_ORIGIN=$(grep -q '^source' "$SNAP/audit_status.txt" 2>/dev/null && echo 'fichiers de règles' || echo 'auditctl -l (règles chargées)') ;;
        audit_immutable)
            snapfile audit_status.txt || { ne "État d'audit non collecté"; return; }
            if grep -q '^source' "$SNAP/audit_status.txt"; then
                O_ORIGIN='fichiers de règles'
                grep -Eq '^[[:space:]]*-e[[:space:]]+2' "$SNAP/audit_rules.txt" 2>/dev/null && O_VALUE=1 || O_VALUE=0
            else
                O_ORIGIN='auditctl -s'
                grep -Eq '^enabled[[:space:]]+2' "$SNAP/audit_status.txt" && O_VALUE=1 || O_VALUE=0
            fi
            O_TEXT="règles verrouillées : $O_VALUE" ;;
        logs_persistent)
            v=${LOGS[journald_storage]:-}
            O_VALUE=0
            { [ "$(lower "$v")" = persistent ] || { [ "$(lower "$v")" != volatile ] && [ "$(lower "$v")" != none ] && [ "${LOGS[var_log_journal]:-0}" = 1 ]; } || [ "${SVCA[rsyslog]:-}" = active ] || [ "${SVCA[syslog-ng]:-}" = active ]; } && O_VALUE=1
            O_TEXT="journald Storage=${v:-auto} ; /var/log/journal : ${LOGS[var_log_journal]:-?} ; rsyslog : ${SVCA[rsyslog]:-?}"; O_ORIGIN='journald.conf, systemctl' ;;
        logs_remote)
            O_VALUE=0
            { [ "${LOGS[remote_forward]:-0}" = 1 ] || [ "${SVCA[systemd-journal-upload]:-}" = active ]; } && O_VALUE=1
            O_TEXT="transfert rsyslog/syslog-ng : ${LOGS[remote_forward]:-0} ; systemd-journal-upload : ${SVCA[systemd-journal-upload]:-?}"; O_ORIGIN='rsyslog.conf, syslog-ng.conf, systemctl' ;;
        selinux)
            v=${MAC[selinux]:-absent}
            O_VALUE=$v; O_TEXT="getenforce : $v (configuration : ${MAC[selinux_config]:-?})"; O_ORIGIN='getenforce' ;;
        apparmor)
            v=${MAC[apparmor_enabled]:-}
            if [ "$v" != Y ]; then O_VALUE=0; O_TEXT="AppArmor non activé dans le noyau (${v:-absent})"; O_ORIGIN='/sys/module/apparmor'; return; fi
            [ -z "${MAC[aa_enforce]:-}" ] && { ne "Profils AppArmor : nécessite le profil Privilégié (aa-status)"; return; }
            O_VALUE=0; [ "${MAC[aa_unconfined]:-0}" = 0 ] && [ "${MAC[aa_enforce]:-0}" -gt 0 ] && O_VALUE=1
            O_TEXT="profils enforce : ${MAC[aa_enforce]} ; complain : ${MAC[aa_complain]:-0} ; processus confinables non confinés : ${MAC[aa_unconfined]:-0}"; O_ORIGIN='aa-status' ;;
        grub_password)
            [ "${GRUB[readable]:-0}" = 1 ] || { if [ "$H_ROOT" = 1 ]; then na "Configuration GRUB introuvable (autre chargeur ?)"; else ne "Configuration GRUB illisible : nécessite le profil Privilégié"; fi; return; }
            O_VALUE=${GRUB[password]:-0}; O_TEXT="mot de passe GRUB : $([ "$O_VALUE" = 1 ] && echo présent || echo absent)"; O_ORIGIN='grub.cfg, user.cfg (présence seulement)' ;;
        grub_perm)
            local bad='' p2
            n=0
            for p2 in "${!PERM_MODE[@]}"; do
                case "$p2" in */grub.cfg|*/user.cfg) n=$((n + 1)); local m=${PERM_MODE[$p2]}
                    if [ "${PERM_UID[$p2]}" != 0 ] || [ $((8#$m & 8#077)) -ne 0 ]; then bad+="${bad:+, }$p2 ($m)"; fi ;; esac
            done
            [ "$n" = 0 ] && { na "Aucun fichier grub.cfg trouvé"; return; }
            O_VALUE=$( [ -z "$bad" ] && echo 0 || echo "$bad" | tr ',' '\n' | wc -l); O_TEXT="${bad:-droits conformes}"; O_ORIGIN='stat' ;;
        perms_accounts)
            local bad='' p2 mx
            for p2 in /etc/passwd:644 /etc/group:644 /etc/shadow:640 /etc/gshadow:640; do
                f=${p2%%:*}; mx=${p2##*:}
                [ -n "${PERM_MODE[$f]:-}" ] || continue
                if [ $((8#${PERM_MODE[$f]} & ~8#$mx)) -ne 0 ] || [ "${PERM_UID[$f]}" != 0 ]; then bad+="${bad:+, }$f (${PERM_MODE[$f]}, uid ${PERM_UID[$f]})"; fi
            done
            O_VALUE=$( [ -z "$bad" ] && echo 0 || echo "$bad" | tr ',' '\n' | wc -l); O_TEXT="${bad:-droits conformes}"; O_ORIGIN='stat' ;;
        separate_mount)
            snapfile mounts.txt || { ne "Montages non collectés"; return; }
            if awk -v p="${w[1]}" '$2==p' "$SNAP/mounts.txt" | grep -q .; then O_VALUE=1; O_TEXT="${w[1]} monté séparément ($(awk -v p="${w[1]}" '$2==p {print $3}' "$SNAP/mounts.txt" | head -n1))"; else O_VALUE=0; O_TEXT="${w[1]} sur la partition parente"; fi
            O_ORIGIN='/proc/self/mounts' ;;
        separate_missing)
            snapfile mounts.txt || { ne "Montages non collectés"; return; }
            local miss='' p
            for p in ${w[1]//,/ }; do awk -v p="$p" '$2==p' "$SNAP/mounts.txt" | grep -q . || miss+="${miss:+, }$p"; done
            O_VALUE=$( [ -z "$miss" ] && echo 0 || echo "$miss" | tr ',' '\n' | wc -l); O_TEXT="Sans partition dédiée : ${miss:-aucun}"; O_ORIGIN='/proc/self/mounts' ;;
        mount_opts)
            snapfile mounts.txt || { ne "Montages non collectés"; return; }
            local opts miss='' o
            opts=$(awk -v p="${w[1]}" '$2==p {print $4}' "$SNAP/mounts.txt" | tail -n1)
            [ -z "$opts" ] && { na "${w[1]} n'est pas un point de montage distinct (voir la règle de partition)"; return; }
            for o in ${w[2]//,/ }; do [[ ",$opts," == *",$o,"* ]] || miss+="${miss:+, }$o"; done
            O_VALUE=$( [ -z "$miss" ] && echo 0 || echo "$miss" | tr ',' '\n' | wc -l); O_TEXT="Options manquantes sur ${w[1]} : ${miss:-aucune}"; O_ORIGIN='/proc/self/mounts' ;;
        ww_nosticky)
            snapfile ww_dirs.txt || { ne "${ERR[ww_dirs]:-Recherche non effectuée}"; return; }
            O_VALUE=$(grep -c . "$SNAP/ww_dirs.txt")
            # Liste vide après une coupure : rien ne prouve l'absence de répertoire, donc non évalué.
            [ "$O_VALUE" = 0 ] && [ -n "${ERR[ww_dirs]:-}" ] && { ne "${ERR[ww_dirs]}"; return; }
            O_TEXT="$O_VALUE répertoire(s)$( [ "$O_VALUE" -gt 0 ] && printf ' : %s' "$(head -n5 "$SNAP/ww_dirs.txt" | paste -sd, -)")"
            O_ORIGIN='find -xdev sur les systèmes de fichiers locaux'
            [ "$H_ROOT" = 1 ] || O_ORIGIN+=' (sans root : répertoires non lisibles ignorés)' ;;
        modules)
            local bad='' m
            for m in ${w[1]//,/ }; do
                [ -n "${MODD[$m]:-}" ] || { ne "Module $m non collecté"; return; }
                [ "${MODD[$m]}" = '?' ] && { ne "modprobe absent de l'hôte : chargement des modules non vérifiable"; return; }
                if [ "${MODL[$m]}" = 1 ] || [ "${MODD[$m]}" != 1 ]; then bad+="${bad:+, }$m$([ "${MODL[$m]}" = 1 ] && echo ' (chargé)')"; fi
            done
            O_VALUE=$( [ -z "$bad" ] && echo 0 || echo "$bad" | tr ',' '\n' | wc -l); O_TEXT="Modules chargeables : ${bad:-aucun}"; O_ORIGIN='modprobe -n, /proc/modules' ;;
        pkgs_present)
            local inst='' p
            for p in ${w[1]//,/ }; do
                v=${PKG[$p]:-}
                [ "$v" = '?' ] && { ne "Gestionnaire de paquets inconnu"; return; }
                [ "$v" = 1 ] && inst+="${inst:+, }$p"
            done
            O_VALUE=$( [ -z "$inst" ] && echo 0 || echo "$inst" | tr ',' '\n' | wc -l); O_TEXT="Installés : ${inst:-aucun}"; O_ORIGIN='dpkg ou rpm' ;;
        ssh_guard)
            # Protection contre la force brute : sans serveur SSH, rien à protéger.
            sshd_ready || return ;&
        svcs_active)
            svc_known || return
            local act='' s2
            for s2 in ${w[1]//,/ }; do
                { [ "${SVCA[$s2]:-}" = active ] || [ "${SVCE[$s2]:-}" = enabled ]; } && act+="${act:+, }$s2 (${SVCE[$s2]}/${SVCA[$s2]})"
            done
            O_VALUE=$( [ -z "$act" ] && echo 0 || echo "$act" | tr ',' '\n' | wc -l); O_TEXT="Actifs ou activés : ${act:-aucun}"; O_ORIGIN='systemctl' ;;
        docker_daemon|docker_userns|docker_tcp|docker_sock|docker_group|docker_ctr)
            [ "${DK[present]:-0}" = 1 ] || { na "Docker absent de la machine"; return; }
            local dj='' exec=${DK[unit_exec]:-}
            [ -r "$SNAP/docker_daemon.txt" ] && dj=$(cat "$SNAP/docker_daemon.txt")
            case "$t" in
                docker_daemon)
                    v=$(dk_json "$dj" "${w[1]}"); O_ORIGIN='/etc/docker/daemon.json'
                    if [ -z "$v" ]; then case "${w[1]}" in icc|userland-proxy) v=true ;; *) v=false ;; esac; O_ORIGIN='défaut de Docker (non défini)'; fi
                    O_VALUE=$v; O_TEXT="${w[1]} = $v" ;;
                docker_userns)
                    v=$(dk_json "$dj" userns-remap); v=${v//\"/}
                    O_VALUE=0; [ -n "$v" ] && O_VALUE=1; O_TEXT="userns-remap = ${v:-non défini}"; O_ORIGIN='/etc/docker/daemon.json' ;;
                docker_tcp)
                    local tcp=0 tls=0
                    { [[ $dj =~ \"hosts\"[^]]*tcp:// ]] || [[ $exec =~ (-H|--host)[=[:space:]]*tcp:// ]]; } && tcp=1
                    { [ "$(dk_json "$dj" tlsverify)" = true ] || [[ $exec == *--tlsverify* ]]; } && tls=1
                    O_VALUE=0; [ "$tcp" = 1 ] && [ "$tls" = 0 ] && O_VALUE=1
                    O_TEXT="API sur TCP : $( [ "$tcp" = 1 ] && echo oui || echo non) ; vérification TLS des clients : $( [ "$tls" = 1 ] && echo oui || echo non)"; O_ORIGIN='daemon.json, unité docker.service' ;;
                docker_sock)
                    [ -n "${DK[sock_mode]:-}" ] || { na "Socket /var/run/docker.sock absent"; return; }
                    O_VALUE=0; { [ "${DK[sock_uid]}" != 0 ] || [ $((8#${DK[sock_mode]} & 8#007)) -ne 0 ]; } && O_VALUE=1
                    O_TEXT="/var/run/docker.sock : propriétaire $([ "${DK[sock_uid]}" = 0 ] && echo root || echo "UID ${DK[sock_uid]}"), droits ${DK[sock_mode]}"; O_ORIGIN='stat' ;;
                docker_group)
                    v=${DK[group_members]:-}
                    O_VALUE=0; [ -n "$v" ] && O_VALUE=$(printf '%s\n' "${v//,/$'\n'}" | grep -c .)
                    O_TEXT="Membres du groupe docker : ${v:-aucun}"; O_ORIGIN='/etc/group' ;;
                docker_ctr)
                    if [ "${DK[access]:-0}" != 1 ]; then
                        if [ "$H_ROOT" = 1 ]; then ne "Conteneurs non lisibles : démon Docker injoignable (arrêté ?)"; else ne "Conteneurs non lisibles : accès au socket Docker requis (root ou groupe docker)"; fi
                        return
                    fi
                    local name pr usr net mnt bad=''
                    while IFS='|' read -r name pr usr net mnt; do
                        [ -n "$name" ] || continue
                        case "${w[1]}" in
                            privileged) [ "$pr" = true ] ;;
                            hostnet) [ "$net" = host ] ;;
                            sock) [[ ,$mnt == *,/var/run/docker.sock,* || ,$mnt == *,/run/docker.sock,* ]] ;;
                            root) [[ -z $usr || $usr == root || $usr == 0 || $usr == root:* || $usr == 0:* ]] ;;
                        esac && bad+="${bad:+, }${name#/}"
                    done < "$SNAP/docker_containers.tsv"
                    O_VALUE=0; [ -n "$bad" ] && O_VALUE=$(printf '%s\n' "${bad//, /$'\n'}" | grep -c .)
                    O_TEXT="Conteneurs concernés : ${bad:-aucun}"; O_ORIGIN='docker inspect' ;;
            esac ;;
        updates_pending)
            v=${UPD[pending_security]:-}
            [ -z "${UPD[method]:-}" ] && { ne "Gestionnaire de paquets non reconnu"; return; }
            [ -z "$v" ] && { ne "Liste des correctifs de sécurité non lue (cache absent ou profil Standard avec ${UPD[method]})"; return; }
            local age=''
            if is_int "${UPD[cache_epoch]:-0}" && [ "${UPD[cache_epoch]:-0}" -gt 0 ]; then age=$(( (${F[collected_epoch]:-0} - ${UPD[cache_epoch]}) / 86400 )); fi
            O_VALUE=$v; O_TEXT="$v correctif(s) de sécurité en attente (${UPD[method]}, cache vieux de ${age:-?} jours)"; O_ORIGIN="cache ${UPD[method]} (non rafraîchi)" ;;
        repos_unsigned)
            snapfile repos.txt || { ne "Dépôts non collectés"; return; }
            O_VALUE=$(grep -c . "$SNAP/repos.txt"); O_TEXT="${O_VALUE} dépôt(s) sans vérification$( [ "$O_VALUE" -gt 0 ] && printf ' : %s' "$(head -n3 "$SNAP/repos.txt" | paste -sd ';' -)")"; O_ORIGIN='configuration des dépôts' ;;
        os_supported)
            local id=${F[os_id]:-} ver=${F[os_version_id]:-} j found=-1
            for j in "${!LC_OS[@]}"; do
                if [ "${LC_OS[j]}" = "$id" ] && { [ "$ver" = "${LC_VER[j]}" ] || [[ $ver == "${LC_VER[j]}".* ]]; }; then found=$j; fi
            done
            [ "$found" -lt 0 ] && { ne "Distribution $id $ver absente de la table de cycle de vie du catalogue"; return; }
            local eos days
            eos=$(to_epoch "${LC_EOS[found]}"); days=$(( (eos - $(date -u +%s)) / 86400 ))
            O_VALUE=0; [ "$days" -ge 0 ] && O_VALUE=1
            O_TEXT="${LC_NAME[found]} : fin de support le ${LC_EOS[found]} ($([ "$days" -ge 0 ] && echo "dans $days jours" || echo "dépassée de $((-days)) jours"))"; O_ORIGIN='table Lifecycle du catalogue' ;;
        days_since_update)
            v=${UPD[last_install_epoch]:-0}
            { is_int "$v" && [ "$v" -gt 0 ]; } || { ne "Date de la dernière installation de paquet inconnue"; return; }
            O_VALUE=$(( (${F[collected_epoch]:-0} - v) / 86400 )); O_TEXT="Dernière installation de paquet le $(date -u -d "@$v" +%Y-%m-%d) ($O_VALUE jours avant la collecte)"; O_ORIGIN='base des paquets' ;;
        crypto_policy)
            v=$(cat "$SNAP/crypto.txt" 2>/dev/null)
            [ -z "$v" ] && { na "update-crypto-policies absent"; return; }
            O_VALUE=$v; O_TEXT="politique : $v"; O_ORIGIN='update-crypto-policies --show' ;;
        *) ne "Type de contrôle inconnu : $t" ;;
    esac
}

# --- Opérateurs
op_one() {
    # op_one observé opérateur attendu → 0 si satisfait
    local o=$1 op=$2 e=$3 lo hi x
    [ -z "$o" ] && return 1
    case "$op" in
        eq) if is_int "$o" && is_int "$e"; then [ "$o" -eq "$e" ]; else [ "${o,,}" = "${e,,}" ]; fi ;;
        ne) if is_int "$o" && is_int "$e"; then [ "$o" -ne "$e" ]; else [ "${o,,}" != "${e,,}" ]; fi ;;
        ge) is_int "$o" && [ "$o" -ge "$e" ] ;;
        le) is_int "$o" && [ "$o" -le "$e" ] ;;
        between) lo=${e%%:*}; hi=${e##*:}; is_int "$o" && [ "$o" -ge "$lo" ] && [ "$o" -le "$hi" ] ;;
        in) local IFS=','; for x in $e; do [ "${o,,}" = "${x,,}" ] && return 0; done; return 1 ;;
        umask) [[ $o =~ ^0?[0-7]{3,4}$ ]] && [ $(( 8#$o & 8#$e )) -eq $(( 8#$e )) ] ;;
        *) return 1 ;;
    esac
}
op_test() {
    # Teste O_VALUE, ou chaque valeur de O_VALUES.
    local op=$1 e=$2 v
    if [ ${#O_VALUES[@]} -gt 0 ]; then
        for v in "${O_VALUES[@]}"; do op_one "$v" "$op" "$e" || return 1; done
        return 0
    fi
    op_one "$O_VALUE" "$op" "$e"
}
fmt_expected() {
    local op=$1 e=$2
    case "$op" in
        eq) echo "= $e" ;; ne) echo "≠ $e" ;; ge) echo ">= $e" ;; le) echo "<= $e" ;; in) echo "∈ {$e}" ;;
        between) echo "entre ${e%%:*} et ${e##*:}" ;; umask) echo "masque incluant $e" ;; *) echo "$op $e" ;;
    esac
}
resolve_expected() { local e=$1; [[ $e == threshold:* ]] && e=${M[${e#threshold:}]:-}; printf '%s' "$e"; }

# =============================================================================================
# Évaluation d'un hôte
# =============================================================================================
level_rank() { case "${1,,}" in minimal) echo 1 ;; intermediaire) echo 2 ;; renforce) echo 3 ;; eleve) echo 4 ;; *) echo 2 ;; esac; }
POINTS_Critical=40; POINTS_High=15; POINTS_Medium=5; POINTS_Low=1; POINTS_Info=0

evaluate_host() {
    # Produit HOST_JSON, ajoute les lignes CSV et le fragment HTML de l'hôte.
    local i ref_json findings='' csv_rows=''
    local -A CROW=() CCNT=()  # lignes du rapport par famille et par rang de statut
    local -A CAT_SCORE
    local -A BY_C BY_NC
    local -A MX_C=() MX_NC=() MX_GAP=()  # matrice : par famille et référentiel, et écarts par famille
    local n_c=0 n_nc=0 n_exc=0 n_ne=0 n_na=0
    for i in "${SEL_IDX[@]}"; do
        local rid=${R_ID[i]} status='' basis='' cause='' pts=0 refs_out='' exc_json='null' hsf_exp=''
        local -a refs=()
        # Applicabilité de la règle
        local fam=${R_FAM[i]}
        if [ "${R_EXTRA[i]:-}" = 1 ] && [ "${M[LEVEL]:-}" != maximal ]; then
            status=NotApplicable; cause='Ajout de durcissement Ataraxie : évalué au niveau Maximal'
        elif [ "$fam" != all ] && ! match_any "$H_FAMILY" "$fam"; then
            status=NotApplicable; cause="Famille $H_FAMILY non concernée"
        elif [ "$rid" = HSF-L-NET-001 ] && match_any "$H_NAME" "${M[ROUTER_HOSTS]}"; then
            status=NotApplicable; cause='Hôte déclaré routeur (ROUTER_HOSTS)'
        else
            observe "${R_CHECK[i]}"
            if [ "$O_STATE" = na ]; then status=NotApplicable; cause=$O_CAUSE
            elif [ "$O_STATE" = ne ]; then status=NotEvaluated; cause=$O_CAUSE
            fi
        fi
        local sel_c=0 sel_nc=0 hasref=0
        local -A SRC_V=()
        if [ -z "$status" ]; then
            local rec
            if [ -n "${R_REFS[i]}" ]; then
                while IFS= read -r -d "$RS" rec; do
                    local src doc dist rref rtitle rlevel rprec rnat rop rval verdict='' reason='' selected=false exp
                    IFS="$US" read -r src doc dist rref rtitle rlevel rprec rnat rop rval <<< "$rec"
                    [ "$dist" != '*' ] && [ "$dist" != "$H_DISTRO" ] && continue
                    match_any "$src" "$SELECTED" && selected=true
                    exp=$(resolve_expected "$rval")
                    if [ "$src" = ANSSI ] && [ "$(level_rank "$rlevel")" -gt "$(level_rank "${M[ANSSI_LEVEL]}")" ]; then
                        verdict=NotApplicable; reason="Niveau ANSSI $rlevel non retenu (mission : ${M[ANSSI_LEVEL]})"
                    elif [ "$src" = CIS ]; then
                        local lv=${rlevel%%|*}; [ "$H_ROLE" = workstation ] && lv=${rlevel##*|}
                        if [ "$lv" = L2 ] && [ "${M[CIS_LEVEL]}" = 1 ]; then verdict=NotApplicable; reason="Niveau CIS L2 non retenu"; rlevel=$lv; else rlevel=$lv; fi
                    fi
                    if [ -z "$verdict" ]; then
                        if op_test "$rop" "$exp"; then verdict=Compliant; else verdict=NonCompliant; fi
                        if [ "$selected" = true ]; then
                            hasref=1
                            if [ "$verdict" = Compliant ]; then sel_c=$((sel_c + 1)); else sel_nc=$((sel_nc + 1)); fi
                        fi
                        if [ "$verdict" = NonCompliant ]; then SRC_V[$src]=NonCompliant; elif [ -z "${SRC_V[$src]:-}" ]; then SRC_V[$src]=Compliant; fi
                    fi
                    refs+=("$src$US$doc$US$rref$US$(fmt_expected "$rop" "$exp")$US$verdict$US$selected$US$rprec$US$rlevel$US$reason$US$rtitle")
                done <<< "${R_REFS[i]}$RS"
            fi
            if [ "$hasref" = 1 ]; then
                basis='Référentiels'
                if [ "$sel_nc" -gt 0 ]; then status=NonCompliant; else status=Compliant; fi
            elif [ -n "${R_TOP[i]}" ]; then
                basis='Cible Ataraxie'
                local texp; texp=$(resolve_expected "${R_TVAL[i]}")
                hsf_exp=$(fmt_expected "${R_TOP[i]}" "$texp")
                if op_test "${R_TOP[i]}" "$texp"; then status=Compliant; else status=NonCompliant; fi
            else
                status=NotApplicable; cause='Aucun référentiel retenu ne couvre ce point pour cette distribution ou ce niveau'
            fi
        fi
        # Dérogations
        local xstate=''
        if [ "$status" = NonCompliant ]; then
            local x today; today=$(date -u +%s)
            for x in "${!X_RULE[@]}"; do
                [ "${X_RULE[x]}" = "$rid" ] || continue
                match_any "$H_NAME" "${X_SCOPE[x]}" || match_any "${F[fqdn]:-}" "${X_SCOPE[x]}" || continue
                if [ "${R_EXC[i]}" != 1 ]; then xstate='Refusée : règle Critique, dérogation non admise'
                elif [ "$(to_epoch "${X_EXPIRES[x]}")" -lt "$today" ]; then xstate='Expirée'
                else xstate='Active'; status=Exception; fi
                exc_json="{\"Owner\":$(json_esc "${X_OWNER[x]}"),\"ApprovedBy\":$(json_esc "${X_APPR[x]}"),\"Justification\":$(json_esc "${X_JUST[x]}"),\"Expires\":$(json_esc "${X_EXPIRES[x]}"),\"Ticket\":$(json_esc "${X_TICKET[x]}"),\"State\":$(json_esc "$xstate")}"
                journal Audit Exception.Applied "$H_NAME" "$rid" "Dérogation $xstate : $rid" null
                break
            done
        fi
        if [ "$status" = NonCompliant ]; then local pv="POINTS_${R_SEV[i]}"; pts=${!pv}; fi
        local cat=${R_CAT[i]}
        CAT_SCORE[$cat]=$(( ${CAT_SCORE[$cat]:-0} + pts ))
        R_STATUS[i]=$status  # relu par le durcissement (hsf-linux-harden.sh)
        case "$status" in Compliant) n_c=$((n_c + 1)) ;; NonCompliant) n_nc=$((n_nc + 1)) ;; Exception) n_exc=$((n_exc + 1)) ;; NotEvaluated) n_ne=$((n_ne + 1)) ;; NotApplicable) n_na=$((n_na + 1)) ;; esac
        if [[ $status =~ ^(Compliant|NonCompliant|Exception)$ ]]; then
            local s2; for s2 in "${!SRC_V[@]}"; do
                if [ "${SRC_V[$s2]}" = NonCompliant ]; then BY_NC[$s2]=$(( ${BY_NC[$s2]:-0} + 1 )); MX_NC[$cat|$s2]=$(( ${MX_NC[$cat|$s2]:-0} + 1 ))
                else BY_C[$s2]=$(( ${BY_C[$s2]:-0} + 1 )); MX_C[$cat|$s2]=$(( ${MX_C[$cat|$s2]:-0} + 1 )); fi
            done
        fi
        [ "$status" = NonCompliant ] && MX_GAP[$cat]=$(( ${MX_GAP[$cat]:-0} + 1 ))
        # Sorties : JSON, CSV, HTML
        local r rj='' rr src doc rref rexp rver rsel rprec rlevel rreason rtitle
        local -A CSV_REF=() CSV_EXP=() CSV_VER=()
        local refs_html=''
        for r in "${refs[@]+"${refs[@]}"}"; do
            IFS="$US" read -r src doc rref rexp rver rsel rprec rlevel rreason rtitle <<< "$r"
            rj+="${rj:+,}{\"Source\":$(json_esc "$src"),\"Doc\":$(json_esc "$doc"),\"DocTitle\":$(json_esc "${DOC_TITLE[$doc]:-}"),\"DocVersion\":$(json_esc "${DOC_VERSION[$doc]:-}"),\"Id\":$(json_esc "$rref"),\"Title\":$(json_esc "$rtitle"),\"Nature\":\"Recommandation\",\"Precision\":$(json_esc "$rprec"),\"Level\":$(json_esc "$rlevel"),\"Expected\":$(json_esc "$rexp"),\"Verdict\":$(json_esc "$rver"),\"Reason\":$(json_esc "$rreason"),\"Selected\":$rsel}"
            if [ "$rver" != NotApplicable ]; then
                CSV_REF[$src]+="${CSV_REF[$src]:+ | }$doc $rref"; CSV_EXP[$src]+="${CSV_EXP[$src]:+ | }$rexp"; CSV_VER[$src]+="${CSV_VER[$src]:+ | }$rver"
                refs_html+="<div class=\"ref\"><b>$src</b> $(html_esc "$doc") $(html_esc "$rref") · attendu $(html_esc "$rexp") · <span class=\"$rver\">$(status_fr "$rver")</span> · $rprec$( [ "$rsel" = true ] || echo ' <small>(non retenu)</small>')</div>"
            fi
        done
        [ -n "$hsf_exp" ] && refs_html+="<div class=\"ref\"><b>Ataraxie</b> cible propre · attendu $(html_esc "$hsf_exp")</div>"
        local obs_txt=${O_TEXT:-} obs_or=${O_ORIGIN:-}
        [[ $status =~ ^(NotApplicable|NotEvaluated)$ ]] && [ -z "$basis" ] && { obs_txt=''; obs_or=''; }
        findings+="${findings:+,}{\"RuleId\":$(json_esc "$rid"),\"Title\":$(json_esc "${R_TITLE[i]}"),\"Category\":$(json_esc "$cat"),\"Severity\":$(json_esc "${R_SEV[i]}"),\"Points\":$pts,\"Status\":$(json_esc "$status"),\"Basis\":$(json_esc "$basis"),\"Cause\":$(json_esc "$cause"),\"Observed\":$(json_esc "$obs_txt"),\"Origin\":$(json_esc "$obs_or"),\"HsfExpected\":$(json_esc "$hsf_exp"),\"Referentials\":[${rj}],\"Exception\":$exc_json,\"Remediation\":{\"Action\":$(json_esc "${R_REMED[i]}"),\"Risks\":$(json_esc "${R_RISK[i]}")}}"
        local excs=''
        [ "$exc_json" != null ] && excs="$xstate"
        CSV_OUT+=$(printf '%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s;%s' "$(csv_esc "$H_NAME")" "$(csv_esc "$H_ROLE")" "$(csv_esc "${H_DISTRO:-${F[os_id]:-}}")" "$(csv_esc "$rid")" "$(csv_esc "${R_TITLE[i]}")" "$(csv_esc "$cat")" "$(csv_esc "${R_SEV[i]}")" "$(csv_esc "$status")" "$(csv_esc "$basis")" "$(csv_esc "$cause")" "$(csv_esc "$obs_txt")" "$(csv_esc "$obs_or")")
        for src in ANSSI CIS STIG; do CSV_OUT+=";$(csv_esc "${CSV_REF[$src]:-}");$(csv_esc "${CSV_EXP[$src]:-}");$(csv_esc "${CSV_VER[$src]:-}")"; done
        CSV_OUT+=";$(csv_esc "$hsf_exp");$(csv_esc "$excs");$(csv_esc "${R_REMED[i]}")"$'\n'
        if [ "$status" = NonCompliant ]; then
            PLAN_N=$((PLAN_N + 1))
            local expby=''
            for r in "${refs[@]+"${refs[@]}"}"; do
                IFS="$US" read -r src doc rref rexp rver rsel rprec rlevel rreason rtitle <<< "$r"
                [ "$rsel" = true ] && [ "$rver" = NonCompliant ] && expby+="${expby:+,}$(json_esc "$src ($doc $rref) : $rexp")"
            done
            [ -z "$expby" ] && [ -n "$hsf_exp" ] && expby=$(json_esc "HSF : $hsf_exp")
            PLAN_OPS+="${PLAN_OPS:+,}{\"OpId\":\"$(printf 'OP-%05d' "$PLAN_N")\",\"Host\":$(json_esc "$H_NAME"),\"RuleId\":$(json_esc "$rid"),\"Title\":$(json_esc "${R_TITLE[i]}"),\"Severity\":$(json_esc "${R_SEV[i]}"),\"Observed\":$(json_esc "$obs_txt"),\"ExpectedBy\":[${expby}],\"Action\":$(json_esc "${R_REMED[i]}"),\"Risks\":$(json_esc "${R_RISK[i]}"),\"Status\":\"Proposée (non appliquée)\"}"
        fi
        local obs_html
        obs_html="$(html_esc "$obs_txt")$( [ -n "$obs_or" ] && printf ' <small>(%s)</small>' "$(html_esc "$obs_or")")$( [ -n "$cause" ] && printf '<br><small>%s</small>' "$(html_esc "$cause")")$( [ -n "$xstate" ] && printf '<br><small>Dérogation %s</small>' "$(html_esc "$xstate")")"
        local rem=''; [ "$status" = NonCompliant ] && rem="$(html_esc "${R_REMED[i]}")<br><small>Risque : $(html_esc "${R_RISK[i]}")</small>"
        local row="<tr><td><b>$rid</b><br>$(html_esc "${R_TITLE[i]}")</td><td>${R_SEV[i]}</td><td class=\"st $status\">$(status_fr "$status")</td><td>$obs_html</td><td>$refs_html</td><td>$rem</td></tr>"
        local k=4; case "$status" in NonCompliant|Exception) k=1 ;; NotEvaluated) k=2 ;; Compliant) k=3 ;; esac
        CROW["$cat|$k"]+=$row; CCNT["$cat|$k"]=$(( ${CCNT["$cat|$k"]:-0} + 1 ))
    done
    # Scores et indices
    local cats='' score=0 c v
    for c in "${!CAT_SCORE[@]}"; do v=${CAT_SCORE[$c]}; [ "$v" -gt 100 ] && v=100; cats+="${cats:+,}\"$c\":$v"; [ "$v" -gt "$score" ] && score=$v; done
    local total=${#SEL_IDX[@]} applicable evaluated coverage compliance='null'
    applicable=$((total - n_na)); evaluated=$((applicable - n_ne))
    coverage=$(awk -v e="$evaluated" -v a="$applicable" 'BEGIN{ if (a>0) printf "%.1f", 100*e/a; else print 0 }')
    [ $((n_c + n_nc)) -gt 0 ] && compliance=$(awk -v c="$n_c" -v n="$n_nc" 'BEGIN{printf "%.1f", 100*c/(c+n)}')
    local byref='' bhtml='' idx
    for c in ANSSI CIS STIG; do
        local bc=${BY_C[$c]:-0} bn=${BY_NC[$c]:-0} sel=false
        match_any "$c" "$SELECTED" && sel=true
        idx=null; [ $((bc + bn)) -gt 0 ] && idx=$(awk -v c="$bc" -v n="$bn" 'BEGIN{printf "%.1f", 100*c/(c+n)}')
        byref+="${byref:+,}\"$c\":{\"Selected\":$sel,\"Compliant\":$bc,\"NonCompliant\":$bn,\"Index\":$idx}"
        bhtml+="<td class=\"num\">$( [ "$idx" = null ] && echo '—' || echo "$idx % <small>($bc/$((bc + bn)))</small>")$( [ "$sel" = true ] || echo ' <small>(non retenu)</small>')</td>"
    done
    # Matrice de score : chaque famille, son score de risque, ses écarts et l'indice de chaque référentiel.
    local mxj='' mxh='' mc mrisk mi mb mn band
    for c in "${CAT_ORDER[@]}"; do
        [ -n "${CAT_SCORE[$c]+x}" ] || continue
        mrisk=${CAT_SCORE[$c]}; [ "$mrisk" -gt 100 ] && mrisk=100
        if [ "$mrisk" -lt 15 ]; then band=low; elif [ "$mrisk" -lt 40 ]; then band=mid; else band=high; fi
        local mref='' mrow=''
        for mc in ANSSI CIS STIG; do
            mb=${MX_C[$c|$mc]:-0}; mn=${MX_NC[$c|$mc]:-0}; mi=null
            if [ $((mb + mn)) -gt 0 ]; then
                mi=$(awk -v c="$mb" -v n="$mn" 'BEGIN{printf "%.1f", 100*c/(c+n)}')
                mrow+="<td class=\"num idx-$(awk -v i="$mi" 'BEGIN{print (i>=80)?"hi":(i>=50)?"mid":"lo"}')\">${mi%.0} % <small>($mb/$((mb + mn)))</small></td>"
            else mrow+='<td class="num"><small>—</small></td>'; fi
            mref+="${mref:+,}\"$mc\":{\"Compliant\":$mb,\"NonCompliant\":$mn,\"Index\":$mi}"
        done
        mxj+="${mxj:+,}{\"Category\":$(json_esc "$c"),\"Label\":$(json_esc "${CAT_LABEL[$c]}"),\"Risk\":$mrisk,\"NonCompliant\":${MX_GAP[$c]:-0},\"Referentials\":{$mref}}"
        mxh+="<tr><td>$(html_esc "${CAT_LABEL[$c]}")</td><td class=\"risk $band\"><span class=\"mbar\"><span style=\"width:$mrisk%\"></span></span> <b>$mrisk</b></td><td class=\"num\">${MX_GAP[$c]:-0}</td>$mrow</tr>"
    done
    local errs
    errs=$(awk -F'\t' 'NF>=1 && $1!="" {printf "%s\"%s\":%s", (n++?",":""), $1, "true"}' "$SNAP/errors.tsv" 2>/dev/null)
    HOST_JSON="{\"Host\":{\"Name\":$(json_esc "$H_NAME"),\"Fqdn\":$(json_esc "${F[fqdn]:-}"),\"Role\":$(json_esc "$H_ROLE"),\"RoleOrigin\":$(json_esc "$H_ROLE_ORIGIN"),\"Family\":$(json_esc "$H_FAMILY"),\"DistroKey\":$(json_esc "$H_DISTRO"),\"Os\":$(json_esc "${F[os_pretty]:-}"),\"Kernel\":$(json_esc "${F[kernel]:-}"),\"Virtualization\":$(json_esc "${F[virt]:-}"),\"CollectedAt\":$(json_esc "${F[collected_at]:-}"),\"CollectedAs\":$(json_esc "${F[user]:-}"),\"Elevated\":$( [ "$H_ROOT" = 1 ] && echo true || echo false),\"CollectionErrors\":{${errs}}},\"Counts\":{\"Compliant\":$n_c,\"NonCompliant\":$n_nc,\"Exception\":$n_exc,\"NotEvaluated\":$n_ne,\"NotApplicable\":$n_na},\"Coverage\":{\"Applicable\":$applicable,\"Evaluated\":$evaluated,\"Percent\":$coverage},\"ComplianceIndex\":$compliance,\"ByReferential\":{${byref}},\"Scores\":{\"Host\":$score,\"Categories\":{${cats}}},\"Matrix\":[${mxj}],\"Findings\":[${findings}]}"
    H_SCORE=$score; H_COVERAGE=$coverage; H_NC=$n_nc; H_NE=$n_ne
    SUMMARY_ROWS+="<tr><td><a href=\"#h-$(html_esc "$H_NAME")\">$(html_esc "$H_NAME")</a></td><td>$(html_esc "${F[os_pretty]:-}")</td><td>$H_ROLE</td><td class=\"num\">$score</td><td class=\"num\">$coverage %</td>$bhtml<td class=\"num\">$n_nc</td><td class=\"num\">$n_ne</td></tr>"
    local sect="<section id=\"h-$(html_esc "$H_NAME")\"><h2>$(html_esc "$H_NAME") <span class=\"pill\">$(html_esc "${F[os_pretty]:-}")</span> <span class=\"pill\">score $score</span></h2><p><small>Clé de distribution ${H_DISTRO:-aucune} · famille $H_FAMILY · noyau $(html_esc "${F[kernel]:-}") · collecté le $(html_esc "${F[collected_at]:-}") par $(html_esc "${F[user]:-}") (root : $H_ROOT)</small></p>"
    sect+="<h3>Matrice de score</h3><p><small>Une ligne par famille. Le risque va de 0 (rien à faire) à 100 ; chaque référentiel donne sa part de règles conformes dans la famille, sans jamais être mélangé aux autres.</small></p><table class=\"mx\"><tr><th>Famille</th><th>Risque (sur 100)</th><th class=\"num\">Écarts</th><th class=\"num\">ANSSI</th><th class=\"num\">CIS</th><th class=\"num\">STIG</th></tr>$mxh</table>"
    local th='<table><tr><th>Règle</th><th>Sévérité</th><th>Statut</th><th>Observé</th><th>Référentiels</th><th>Remédiation proposée</th></tr>'
    # Une section par famille, ouverte si elle a des écarts ou des non-évalués ; les écarts d'abord.
    local c2 n1 n2 n3 n4 open sum
    for c2 in "${CAT_ORDER[@]}"; do
        n1=${CCNT["$c2|1"]:-0}; n2=${CCNT["$c2|2"]:-0}; n3=${CCNT["$c2|3"]:-0}; n4=${CCNT["$c2|4"]:-0}
        [ $((n1 + n2 + n3 + n4)) -eq 0 ] && continue
        open=''; [ $((n1 + n2)) -gt 0 ] && open=' open'
        sum="$n1 écart(s) ou dérogation(s), $n2 non évalué(s), $n3 conforme(s)"; [ "$n4" -gt 0 ] && sum+=", $n4 non applicable(s)"
        sect+="<details$open><summary>$(html_esc "${CAT_LABEL[$c2]}") <small>($c2 : $sum)</small></summary>$th${CROW["$c2|1"]:-}${CROW["$c2|2"]:-}${CROW["$c2|3"]:-}${CROW["$c2|4"]:-}</table></details>"
    done
    HOST_SECTIONS+="$sect</section>"
}
status_fr() { case "$1" in Compliant) echo Conforme ;; NonCompliant) echo 'Non conforme' ;; Exception) echo Dérogation ;; NotEvaluated) echo 'Non évalué' ;; NotApplicable) echo 'Non applicable' ;; *) echo "$1" ;; esac; }

# =============================================================================================
# Assistant interactif : listes à choix et à cocher (whiptail ou dialog s'ils sont installés,
# menus texte sinon). Il ne fait que renseigner les options : les contrôles avant opération
# s'appliquent ensuite exactement comme pour une ligne de commande.
# =============================================================================================
UI_KIND=text; UI_ROWS=24; UI_COLS=80; UI_LOCALE=C
declare -a UI_BTN
ui_init() {
    { : < /dev/tty > /dev/tty; } 2>/dev/null || die HSF.CORE.013 "Le mode interactif exige un terminal (/dev/tty)."
    if [ "${1:-}" != text ]; then
        if command -v whiptail >/dev/null 2>&1; then UI_KIND=whiptail
        elif command -v dialog >/dev/null 2>&1; then UI_KIND=dialog
        fi
    fi
    local size; size=$(stty size < /dev/tty 2>/dev/null)
    UI_ROWS=${size% *}; UI_COLS=${size#* }
    { is_int "$UI_ROWS" && [ "$UI_ROWS" -ge 10 ]; } || UI_ROWS=24
    { is_int "$UI_COLS" && [ "$UI_COLS" -ge 40 ]; } || UI_COLS=80
    # Terminal trop petit pour des boîtes lisibles : menus texte.
    { [ "$UI_ROWS" -lt 20 ] || [ "$UI_COLS" -lt 70 ]; } && UI_KIND=text
    # whiptail et dialog mesurent les libellés selon les paramètres régionaux : il leur faut UTF-8.
    UI_LOCALE=C
    if [[ ${HSF_LOCALE_ORIG,,} =~ utf-?8 ]]; then UI_LOCALE=$HSF_LOCALE_ORIG
    elif locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then UI_LOCALE=C.UTF-8
    fi
    [ "$UI_LOCALE" = C ] && [ "$UI_KIND" != text ] && UI_KIND=text
    if [ "$UI_KIND" = whiptail ]; then UI_BTN=(--ok-button Valider --cancel-button Abandonner --yes-button Oui --no-button Non)
    else UI_BTN=(--ok-label Valider --cancel-label Abandonner --yes-label Oui --no-label Non); fi
}
ui_out() { printf '%s\n' "$@" > /dev/tty; }
ui_ask() { local v; printf '%s' "$1" > /dev/tty; IFS= read -r v < /dev/tty || return 1; printf '%s' "$v"; }
ui_width() { local w=$((UI_COLS - 4)); [ "$w" -gt 110 ] && w=110; echo "$w"; }
ui_box() {
    # Boîte whiptail/dialog dessinée sur le terminal ; la réponse sort par le descripteur 3.
    LC_ALL=$UI_LOCALE "$UI_KIND" --output-fd 3 --backtitle "Ataraxie $HSF_VERSION" "${UI_BTN[@]}" "$@" 3>&1 1>/dev/tty 2>/dev/tty < /dev/tty
}
ui_abort() { say "Assistant abandonné : aucune collecte ni évaluation."; exit 0; }
ui_lines() {
    # Lignes occupées par un texte une fois replié à la largeur de la boîte (estimation prudente).
    printf '%s\n' "$1" | awk -v w=$(( $(ui_width) - 12 )) '{ l = length($0); n += (l > w) ? int(l / w) + 1 : 1 } END { print n + 0 }'
}

ui_msg() {
    # ui_msg titre texte
    if [ "$UI_KIND" != text ]; then
        local h=$(( $(ui_lines "$2") + 7 )); [ "$h" -gt $((UI_ROWS - 2)) ] && h=$((UI_ROWS - 2))
        local -a opt=(); [ "$UI_KIND" = whiptail ] && opt=(--scrolltext)
        ui_box --title "$1" "${opt[@]}" --msgbox "$2" "$h" "$(ui_width)" > /dev/null; return 0
    fi
    ui_out '' "== $1 ==" "$2"
    ui_ask 'Entrée pour continuer… ' > /dev/null || true
}

ui_menu() {
    # ui_menu titre question défaut étiquette libellé [étiquette libellé…] → étiquette choisie
    local title=$1 prompt=$2 def=$3 k ans; shift 3
    local -a tags=() labels=()
    while [ $# -gt 1 ]; do tags+=("$1"); labels+=("$2"); shift 2; done
    if [ "$UI_KIND" != text ]; then
        local -a items=() opt=()
        for k in "${!tags[@]}"; do items+=("${tags[k]}" "${labels[k]}"); done
        [ -n "$def" ] && opt=(--default-item "$def")
        local lh=${#tags[@]} h; h=$(( $(ui_lines "$prompt") + lh + 7 ))
        if [ "$h" -gt $((UI_ROWS - 2)) ]; then h=$((UI_ROWS - 2)); lh=$((h - $(ui_lines "$prompt") - 7)); [ "$lh" -lt 3 ] && lh=3; fi
        ui_box --title "$title" "${opt[@]}" --menu "$prompt" "$h" "$(ui_width)" "$lh" "${items[@]}"
        return
    fi
    while :; do
        ui_out '' "== $title ==" "$prompt"
        local defn=''
        for k in "${!tags[@]}"; do
            [ "${tags[k]}" = "$def" ] && defn=$((k + 1))
            printf '  %2d) %s\n' $((k + 1)) "${labels[k]}" > /dev/tty
        done
        ans=$(ui_ask "Choix${defn:+ [$defn]} (q = abandonner) : ") || return 1
        ans=${ans// /}
        [ -z "$ans" ] && [ -n "$defn" ] && { printf '%s' "$def"; return 0; }
        [ "$ans" = q ] && return 1
        if is_int "$ans" && [ "$ans" -ge 1 ] && [ "$ans" -le ${#tags[@]} ]; then printf '%s' "${tags[ans - 1]}"; return 0; fi
        ui_out 'Réponse invalide.'
    done
}

ui_checklist() {
    # ui_checklist titre question étiquette libellé ON|OFF [...] → étiquettes cochées, séparées par des virgules
    local title=$1 prompt=$2 k ans tok a b; shift 2
    local -a tags=() labels=() state=()
    while [ $# -gt 2 ]; do tags+=("$1"); labels+=("$2"); state+=("$3"); shift 3; done
    if [ "$UI_KIND" != text ]; then
        local -a items=()
        for k in "${!tags[@]}"; do items+=("${tags[k]}" "${labels[k]}" "${state[k]}"); done
        local lh=${#tags[@]} h out; h=$(( $(ui_lines "$prompt") + lh + 7 ))
        if [ "$h" -gt $((UI_ROWS - 2)) ]; then h=$((UI_ROWS - 2)); lh=$((h - $(ui_lines "$prompt") - 7)); [ "$lh" -lt 3 ] && lh=3; fi
        out=$(ui_box --title "$title" --separate-output --checklist "$prompt" "$h" "$(ui_width)" "$lh" "${items[@]}") || return 1
        printf '%s' "$out" | tr -d '"' | paste -sd, -
        return 0
    fi
    while :; do
        ui_out '' "== $title ==" "$prompt"
        for k in "${!tags[@]}"; do
            printf '  [%s] %2d) %-9s %s\n' "$( [ "${state[k]}" = ON ] && echo x || echo ' ')" $((k + 1)) "${tags[k]}" "${labels[k]}" > /dev/tty
        done
        ans=$(ui_ask 'Numéros à cocher ou décocher (ex. 1,3-5), t = tout, a = aucun, Entrée = valider, q = abandonner : ') || return 1
        case "${ans// /}" in
            '') local out=''; for k in "${!tags[@]}"; do [ "${state[k]}" = ON ] && out+="${out:+,}${tags[k]}"; done; printf '%s' "$out"; return 0 ;;
            q) return 1 ;;
            t) for k in "${!state[@]}"; do state[k]=ON; done ;;
            a) for k in "${!state[@]}"; do state[k]=OFF; done ;;
            *)
                local bad=0; local -a toks=()
                IFS=', ' read -r -a toks <<< "$ans"
                for tok in "${toks[@]}"; do
                    [ -z "$tok" ] && continue
                    if [[ $tok =~ ^([0-9]+)-([0-9]+)$ ]]; then a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}
                    elif is_int "$tok"; then a=$tok; b=$tok
                    else bad=1; continue; fi
                    for ((k = a; k <= b; k++)); do
                        if [ "$k" -ge 1 ] && [ "$k" -le ${#tags[@]} ]; then
                            if [ "${state[k - 1]}" = ON ]; then state[k - 1]=OFF; else state[k - 1]=ON; fi
                        else bad=1; fi
                    done
                done
                [ "$bad" = 1 ] && ui_out 'Certains numéros ont été ignorés (hors liste ou invalides).'
                ;;
        esac
    done
}

ui_input() {
    # ui_input titre question défaut → valeur saisie
    local v
    if [ "$UI_KIND" != text ]; then
        local h=$(( $(ui_lines "$2") + 8 ))
        v=$(ui_box --title "$1" --inputbox "$2" "$h" "$(ui_width)" "$3") || return 1
    else
        ui_out '' "== $1 ==" "$2"
        v=$(ui_ask "${3:+[$3] }(Entrée = valeur proposée, - = vide, q = abandonner) : ") || return 1
        [ "$v" = q ] && return 1
        [ -z "$v" ] && v=$3
    fi
    [ "$v" = - ] && v=''
    printf '%s' "$v"
}

ui_yesno() {
    # ui_yesno titre question défaut(o|n) → code 0 pour oui
    if [ "$UI_KIND" != text ]; then
        local h=$(( $(ui_lines "$2") + 7 )) opt=()
        [ "$3" = n ] && opt=(--defaultno)
        ui_box --title "$1" "${opt[@]}" --yesno "$2" "$h" "$(ui_width)" > /dev/null
        return
    fi
    local v
    ui_out '' "== $1 ==" "$2"
    while :; do
        v=$(ui_ask "$( [ "$3" = n ] && echo '(o/N)' || echo '(O/n)') : ") || return 1
        case "${v,,}" in
            '') [ "$3" = n ] && return 1; return 0 ;;
            o|oui|y|yes) return 0 ;;
            n|non|no) return 1 ;;
        esac
        ui_out 'Répondre o ou n.'
    done
}

ui_onoff() { match_any "$1" "$2" && echo ON || echo OFF; }

wizard() {
    # Renseigne les variables de main (portée dynamique de Bash).
    ui_init "$1"
    local t="Ataraxie $HSF_VERSION - audit Linux" v action i c n me
    local -a items=()
    action=$(ui_menu "$t" 'Que voulez-vous faire ?' local \
        local 'Auditer ce système (local)' \
        ssh 'Auditer des hôtes distants par SSH (profil Privilégié)' \
        offline 'Réévaluer des instantanés déjà collectés (hors ligne)' \
        collect 'Collecter seulement, sans évaluer') || ui_abort
    if [ "$action" = collect ]; then
        collect_only=1
        action=$(ui_menu "$t" 'Collecte sur :' local local 'Ce système' ssh 'Des hôtes distants par SSH') || ui_abort
    fi

    # Profil
    case "$action" in
        ssh) profile=privileged ;;
        local) profile=$(ui_menu "$t" "Profil d'exécution" "$profile" \
                   standard 'Standard : sans root ; les contrôles réservés à root seront « Non évalué »' \
                   privileged 'Privilégié : root, fiche de mission et autorisation écrite obligatoires') || ui_abort ;;
    esac

    # Rôle de ce système (audit local) : la détection sert de réponse par défaut.
    if [ "$action" = local ] && [ "$collect_only" != 1 ]; then
        local det=server; c_graphical >/dev/null && det=workstation
        role=$(ui_menu "$t" "Rôle de ce système (détecté : $( [ "$det" = workstation ] && echo 'poste, environnement graphique présent' || echo 'serveur, aucun environnement graphique'))" "${role:-$det}" \
                   workstation 'Poste de travail' \
                   server 'Serveur') || ui_abort
    fi

    # Fiche de mission
    while :; do
        v=$(ui_input "$t" "Fiche de mission (chemin)$( [ "$profile" = privileged ] && echo ' : obligatoire en profil Privilégié' || echo ' : facultative')" "$mission_file") || ui_abort
        if [ -z "$v" ]; then
            [ "$profile" = privileged ] && { ui_msg "$t" 'Le profil Privilégié exige une fiche de mission.'; continue; }
            mission_file=''; break
        fi
        [ -r "$v" ] && [ -f "$v" ] && { mission_file=$v; break; }
        ui_msg "$t" "Fichier illisible : $v"
    done
    mission_load "$mission_file"

    # Cibles
    case "$action" in
        ssh)
            while :; do
                v=$(ui_input "$t" "Hôtes à auditer : noms séparés par des virgules, ou chemin d'un fichier (un hôte par ligne).
Périmètre de la mission : ${M[SCOPE_HOSTS]}" "${hosts:-$hosts_file}") || ui_abort
                [ -z "$v" ] && { ui_msg "$t" 'Indiquer au moins un hôte.'; continue; }
                if [ -f "$v" ]; then hosts_file=$v; hosts=''; else hosts=$v; hosts_file=''; fi
                break
            done
            ssh_user=$(ui_input "$t" 'Compte SSH (vide = celui de ~/.ssh/config)' "$ssh_user") || ui_abort
            identity=$(ui_input "$t" "Clé SSH (vide = clé par défaut ou agent SSH)" "$identity") || ui_abort
            if ui_yesno "$t" 'Collecter avec « sudo -n » sur les cibles (droits root, sans mot de passe interactif) ?
Sans sudo, les contrôles réservés à root seront « Non évalué ».' o; then use_sudo=1; else use_sudo=0; fi
            ;;
        offline)
            while :; do
                v=$(ui_input "$t" "Dossier des instantanés (dossier « snapshot » d'une exécution précédente)" "$from_snapshot") || ui_abort
                compgen -G "$v/*/facts.tsv" > /dev/null && { from_snapshot=$v; break; }
                ui_msg "$t" "Aucun instantané trouvé dans : $v"
            done
            ;;
    esac

    # Poste d'exécution hors des postes approuvés : acquittement explicite, journalisé.
    if [ "$profile" = privileged ] && [ -z "$from_snapshot" ] && [ "$ack" != 1 ]; then
        me=$(hostname 2>/dev/null)
        if ! match_any "$me" "${M[TRUSTED_HOSTS]}" && [ "$(lower "${M[PAW_ENFORCEMENT]}")" != block ]; then
            if ui_yesno "$t" "$me ne figure pas parmi les postes d'administration approuvés de la mission (TRUSTED_HOSTS).
Continuer suppose l'accord écrit du client. L'acquittement sera journalisé ; changer les secrets du compte utilisé en fin de mission.

Acquitter et continuer ?" n; then ack=1; ack_via=assistant; else ui_abort; fi
        fi
    fi

    if [ "$collect_only" != 1 ]; then
        # Référentiels
        local cur; cur=$(list_norm "${referentials:-${M[REFERENTIALS]}}")
        while :; do
            v=$(ui_checklist "$t" "Référentiels retenus pour le statut des règles.
Les verdicts des référentiels non retenus restent visibles dans les résultats." \
                ANSSI "ANSSI-BP-028 v2.0 (niveau visé par la mission : ${M[ANSSI_LEVEL]})" "$(ui_onoff ANSSI "$cur")" \
                CIS "CIS Benchmarks (niveau L${M[CIS_LEVEL]}, rôle ${M[HOST_ROLE]/auto/détecté par hôte})" "$(ui_onoff CIS "$cur")" \
                STIG 'DISA STIG' "$(ui_onoff STIG "$cur")") || ui_abort
            [ -n "$v" ] && { referentials=$v; break; }
            ui_msg "$t" 'Cocher au moins un référentiel.'
        done

        # Catégories
        while :; do
            items=()
            for c in "${CAT_ORDER[@]}"; do
                n=0; for i in "${!R_ID[@]}"; do [ "${R_CAT[i]}" = "$c" ] && n=$((n + 1)); done
                [ "$n" -gt 0 ] || continue
                items+=("$c" "${CAT_LABEL[$c]} ($n)" "$( { [ -z "$cats" ] && [ -z "$rules" ]; } && echo ON || ui_onoff "$c" "$(list_norm "$cats")")")
            done
            v=$(ui_checklist "$t" 'Catégories de contrôles à évaluer (nombre de règles entre parenthèses)' "${items[@]}") || ui_abort
            [ -n "$v" ] && break
            ui_msg "$t" 'Cocher au moins une catégorie.'
        done
        # Toutes cochées : pas de filtre, la commande équivalente reste simple.
        n=0; for c in "${CAT_ORDER[@]}"; do match_any "$c" "$v" && n=$((n + 1)); done
        if [ "$n" -eq ${#CAT_ORDER[@]} ]; then cats=''; else cats=$v; fi

        # Sévérité minimale
        v=$(ui_menu "$t" 'Sévérité minimale des règles à évaluer' "$(sev_norm "$minsev")" \
            Info 'Toutes les règles' Low 'Low et au-dessus' Medium 'Medium et au-dessus' \
            High 'High et Critical' Critical 'Critical seulement') || ui_abort
        minsev=$v; [ "$v" = Info ] && minsev=''; minsev_set=1

        # Ajustement règle par règle
        if ui_yesno "$t" 'Ajuster la liste règle par règle (décocher des règles) ?' n; then
            selection_resolve "$cats" "$rules" "$excl" "$minsev"
            while :; do
                items=()
                for i in "${SEL_IDX[@]}"; do items+=("${R_ID[i]#HSF-L-}" "[${R_SEV[i]}] ${R_TITLE[i]}" ON); done
                v=$(ui_checklist "$t" 'Règles retenues : décocher celles à ne pas évaluer' "${items[@]}") || ui_abort
                [ -n "$v" ] && break
                ui_msg "$t" 'Garder au moins une règle.'
            done
            for i in "${SEL_IDX[@]}"; do
                match_any "${R_ID[i]#HSF-L-}" "$v" || excl+="${excl:+,}${R_ID[i]#HSF-L-}"
            done
        fi
        selection_resolve "$cats" "$rules" "$excl" "$minsev"

        # Dérogations
        while :; do
            v=$(ui_input "$t" "Fichier de dérogations$( [ -n "${M[EXCEPTIONS_FILE]}" ] && echo " (vide = celui de la fiche de mission : ${M[EXCEPTIONS_FILE]})" || echo ' (vide = aucun)')" "$exc_file") || ui_abort
            { [ -z "$v" ] || [ -r "$v" ]; } && { exc_file=$v; break; }
            ui_msg "$t" "Fichier illisible : $v"
        done
    fi
    if [ -z "$from_snapshot" ]; then
        if ui_yesno "$t" "Rechercher les répertoires inscriptibles par tous (jusqu'à 2 minutes par hôte) ?" o; then quick=0; else quick=1; fi
    fi
    outdir=$(ui_input "$t" 'Dossier de sortie (vide = emplacement par défaut)' "$outdir") || ui_abort

    # Récapitulatif et commande équivalente
    local -a a=("$HSF_SELF")
    [ "$profile" != standard ] && a+=(-p "$profile")
    [ -n "$mission_file" ] && a+=(-m "$mission_file")
    [ -n "$exc_file" ] && a+=(-e "$exc_file")
    [ -n "$hosts" ] && a+=(-H "$hosts")
    [ -n "$hosts_file" ] && a+=(-f "$hosts_file")
    [ -n "$ssh_user" ] && a+=(-u "$ssh_user")
    [ -n "$identity" ] && a+=(-i "$identity")
    [ -n "$ssh_port" ] && a+=(--ssh-port "$ssh_port")
    [ "$use_sudo" = 1 ] && a+=(--sudo)
    [ -n "$from_snapshot" ] && a+=(-s "$from_snapshot")
    [ -n "$role" ] && a+=(--role "$role")
    [ "$collect_only" = 1 ] && a+=(--collect-only)
    if [ "$collect_only" != 1 ]; then
        a+=(-r "$referentials")
        [ -n "$SEL_CATS" ] && a+=(--category "$SEL_CATS")
        [ -n "$SEL_RULES" ] && a+=(--rule "$SEL_RULES")
        [ -n "$SEL_EXCL" ] && a+=(--exclude-rule "$SEL_EXCL")
        { [ "$SEL_MINSEV" != Info ] || [ "$level" = essentiel ]; } && a+=(--min-severity "$SEL_MINSEV")
    fi
    [ "$quick" = 1 ] && a+=(--quick)
    [ "$ack" = 1 ] && a+=(--ack-untrusted-host)
    [ -n "$outdir" ] && a+=(-o "$outdir")
    local cmd='' x
    for x in "${a[@]}"; do
        # Citation lisible : mot nu s'il ne contient que des caractères sûrs, sinon entre apostrophes.
        if [[ $x =~ ^[A-Za-z0-9_./,:=@+-]+$ ]]; then cmd+="${cmd:+ }$x"; else cmd+="${cmd:+ }'${x//\'/\'\\\'\'}'"; fi
    done
    local what
    case "$action" in local) what='Audit de ce système' ;; ssh) what="Audit SSH : ${hosts:-fichier $hosts_file}" ;; *) what="Réévaluation hors ligne : $from_snapshot" ;; esac
    [ "$collect_only" = 1 ] && what="Collecte seule, ${what#Audit }"
    local summary="$what
Profil : $profile$( [ "$ack" = 1 ] && echo ' (poste non approuvé, acquitté)')$( [ -n "$level" ] && echo "
Niveau : $level")
Mission : ${M[MISSION_REFERENCE]} (${M[CLIENT]})"
    [ "$collect_only" != 1 ] && summary+="
Référentiels : ${referentials//,/, }
Contrôles : ${#SEL_IDX[@]} règles sur ${#R_ID[@]} ($(selection_desc))
Dérogations : ${exc_file:-${M[EXCEPTIONS_FILE]:-aucune}}"
    summary+="
Sortie : ${outdir:-emplacement par défaut}

Commande équivalente :
$cmd"
    local -a choices=(run 'Lancer' quit 'Abandonner')
    [ "$collect_only" != 1 ] && choices=(run 'Lancer' save 'Enregistrer la sélection, puis lancer' saveonly 'Enregistrer la sélection sans lancer' quit 'Abandonner')
    v=$(ui_menu "$t" "$summary" run "${choices[@]}") || ui_abort
    case "$v" in
        quit) ui_abort ;;
        save|saveonly)
            save_sel=$(ui_input "$t" 'Fichier de sélection à enregistrer' "${save_sel:-./hsf-selection.conf}") || ui_abort
            [ -n "$save_sel" ] || ui_abort
            if [ "$v" = saveonly ]; then
                selection_save "$save_sel" "$(list_norm "$referentials")"
                say "Sélection enregistrée : $save_sel (${#SEL_IDX[@]} règles). Réutilisation : $HSF_SELF --selection $save_sel"
                exit 0
            fi
            ;;
    esac
    WIZARD_CMD=$cmd
}

# =============================================================================================
# Programme principal
# =============================================================================================
main() {
    local profile=standard mission_file='' exc_file='' outdir='' hosts='' hosts_file='' ssh_user='' identity='' ssh_port='' use_sudo=0
    local from_snapshot='' collect_only=0 referentials='' quick=0 ack=0 verify='' nohtml=0 collect_stdout=0 lists=''
    local role='' level='' minsev_set=0 interactive=0 ui_mode='' sel_file='' save_sel='' cats='' rules='' excl='' minsev='' cli_sel=0 ack_via=option
    while [ $# -gt 0 ]; do
        case "$1" in
            -p|--profile) profile=$(lower "$2"); shift 2 ;;
            -m|--mission) mission_file=$2; shift 2 ;;
            -e|--exceptions) exc_file=$2; shift 2 ;;
            -o|--output) outdir=$2; shift 2 ;;
            -H|--hosts) hosts=$2; shift 2 ;;
            -f|--hosts-file) hosts_file=$2; shift 2 ;;
            -u|--ssh-user) ssh_user=$2; shift 2 ;;
            -i|--identity) identity=$2; shift 2 ;;
            --ssh-port) ssh_port=$2; shift 2 ;;
            --sudo) use_sudo=1; shift ;;
            -s|--from-snapshot) from_snapshot=$2; shift 2 ;;
            --collect-only) collect_only=1; shift ;;
            -r|--referentials) referentials=$2; shift 2 ;;
            --role) role=$(lower "$2"); shift 2 ;;
            --level) die HSF.CONF.038 "L'audit vérifie toujours tout, au niveau Maximal : le niveau sert au durcissement." ;;
            --quick) quick=1; shift ;;
            --ack-untrusted-host) ack=1; shift ;;
            --verify-log) verify=$2; shift 2 ;;
            --no-html) nohtml=1; shift ;;
            --collect-stdout) collect_stdout=1; shift ;;
            --lists) lists=$2; shift 2 ;;
            -I|--interactive) interactive=1; shift ;;
            --text-menu) ui_mode=text; shift ;;
            --selection) sel_file=$2; shift 2 ;;
            --save-selection) save_sel=$2; shift 2 ;;
            --category|--categories) cats=$2; cli_sel=1; shift 2 ;;
            --rule|--rules) rules=$2; cli_sel=1; shift 2 ;;
            --exclude-rule|--exclude-rules) excl=$2; cli_sel=1; shift 2 ;;
            --min-severity) minsev=$2; minsev_set=1; cli_sel=1; shift 2 ;;
            -h|--help) usage; return 0 ;;
            *) say "Option inconnue : $1"; usage; return 2 ;;
        esac
    done

    # Mode collecteur distant : rien d'autre que la collecte, résultat sur la sortie standard.
    if [ "$collect_stdout" = 1 ]; then hsf_collect_stdout "$lists" "$quick"; return $?; fi

    if [ -n "$verify" ]; then journal_verify "$verify"; return $?; fi

    [ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -ge 3 ]; } || die HSF.CORE.010 "L'évaluation exige Bash 4.3 ou ultérieur"
    [[ $profile =~ ^(standard|privileged)$ ]] || die HSF.CORE.011 "Profil inconnu : $profile"
    PROFILE_LABEL=$profile

    local catalog="$HSF_ROOT/rules/hsf-linux-rules.sh"
    [ -r "$catalog" ] || die HSF.CONF.001 "Catalogue introuvable : $catalog"
    # shellcheck source=rules/hsf-linux-rules.sh
    . "$catalog"
    [ ${#R_ID[@]} -gt 0 ] || die HSF.CONF.002 "Catalogue vide"
    catalog_categories
    local catalog_sha; catalog_sha=$(sha256sum "$catalog" | cut -d' ' -f1)

    # --- Sélection des contrôles : fichier, puis options de la ligne de commande, puis assistant
    sel_origin='Catalogue complet'
    if [ -n "$sel_file" ]; then
        selection_load "$sel_file"
        [ -n "$referentials" ] || referentials=$SF_REF
        [ -n "$cats" ] || cats=$SF_CATS
        [ -n "$rules" ] || rules=$SF_RULES
        [ -n "$excl" ] || excl=$SF_EXCL
        [ -n "$minsev" ] || minsev=$SF_MINSEV
        sel_origin="Fichier de sélection $(basename "$sel_file")$( [ "$cli_sel" = 1 ] && echo ' et options')"
    elif [ "$cli_sel" = 1 ]; then
        sel_origin='Options de la ligne de commande'
    fi
    WIZARD_CMD=''
    if [ "$interactive" = 1 ]; then
        wizard "$ui_mode"
        sel_origin='Assistant interactif'
    fi
    mission_load "$mission_file"
    [[ $role =~ ^(|server|workstation)$ ]] || die HSF.CONF.019 "--role : server ou workstation"
    # L'audit vérifie toujours tout, au niveau le plus exigeant ; chaque verdict garde son référentiel et son niveau.
    level=maximal; level_apply; M[LEVEL]=$level
    ROLE_OPT=$role; ROLE_OPT_ORIGIN='Option --role'
    [ "$interactive" = 1 ] && [ -n "$role" ] && ROLE_OPT_ORIGIN="Déclaré par l'opérateur"
    SELECTED=$(list_norm "${referentials:-${M[REFERENTIALS]}}")
    local r_sel; local -a r_arr=()
    IFS=',' read -r -a r_arr <<< "$SELECTED"
    for r_sel in "${r_arr[@]+"${r_arr[@]}"}"; do
        [[ $r_sel =~ ^(ANSSI|CIS|STIG)$ ]] || die HSF.CONF.035 "Référentiel inconnu : $r_sel (ANSSI, CIS ou STIG)"
    done
    [ -n "$SELECTED" ] || die HSF.CONF.035 "Aucun référentiel retenu"
    selection_resolve "$cats" "$rules" "$excl" "$minsev"
    if [ -n "$save_sel" ]; then
        selection_save "$save_sel" "$SELECTED"
        say "Sélection enregistrée : $save_sel (${#SEL_IDX[@]} règles)"
    fi

    # --- Contrôles avant opération (modèle Enter-ADSFMission)
    local remote=0 warnings=() controls=''
    { [ -n "$hosts" ] || [ -n "$hosts_file" ]; } && remote=1
    local is_root=0; [ "$(id -u)" = 0 ] && is_root=1
    [ "$profile" = privileged ] && [ "${M[LOADED]}" != 1 ] && die HSF.CORE.001 "Le profil privilégié exige une fiche de mission (-m)."
    [ "$remote" = 1 ] && [ "$profile" != privileged ] && die HSF.CORE.002 "La collecte SSH relève du profil privilégié (-p privileged)."
    if [ "${M[LOADED]}" = 1 ]; then
        local now s e; now=$(date -u +%s); s=$(to_epoch "${M[START_DATE]}"); e=$(( $(to_epoch "${M[END_DATE]}") + 86399 ))
        { [ "$now" -ge "$s" ] && [ "$now" -le "$e" ]; } || die HSF.CORE.003 "Date du jour hors de la période de mission (${M[START_DATE]} au ${M[END_DATE]})."
        controls+="{\"Control\":\"Période de mission\",\"Result\":\"Pass\",\"Detail\":$(json_esc "${M[START_DATE]} au ${M[END_DATE]}")},"
        [ "$profile" = privileged ] && [ "${M[AUTHORIZED_PROFILE]}" != privileged ] && die HSF.CORE.004 "Profil privilégié demandé, mais la fiche de mission n'autorise que le profil standard."
        [ "$profile" = privileged ] && [ -z "${M[AUTHORIZATION_PRIVILEGED]}" ] && die HSF.CORE.005 "Profil privilégié sans référence d'autorisation écrite (AUTHORIZATION_PRIVILEGED)."
    else
        warnings+=("Aucune fiche de mission : exécution locale en profil standard, rapport non rattaché à une mission.")
    fi
    [ "$profile" = standard ] && [ "$is_root" = 1 ] && [ -z "$from_snapshot" ] && warnings+=("Moindre privilège : profil standard exécuté en root ; un audit standard n'en a pas besoin.")
    [ "$profile" = privileged ] && [ "$remote" = 0 ] && [ "$is_root" = 0 ] && [ -z "$from_snapshot" ] && warnings+=("Profil privilégié sans root : les contrôles qui exigent root seront NotEvaluated.")
    if [ "$profile" = privileged ] && [ -z "$from_snapshot" ]; then
        local me; me=$(hostname 2>/dev/null)
        if ! match_any "$me" "${M[TRUSTED_HOSTS]}"; then
            [ "$(lower "${M[PAW_ENFORCEMENT]}")" = block ] && die HSF.CORE.006 "Profil privilégié refusé : $me n'est pas un poste d'administration approuvé (TRUSTED_HOSTS)."
            [ "$ack" = 1 ] || die HSF.CORE.007 "$me n'est pas un poste d'administration approuvé : relancer avec --ack-untrusted-host après accord écrit du client."
            warnings+=("Profil privilégié exécuté depuis $me, hors postes approuvés, avec acquittement$( [ "$ack_via" = assistant ] && echo ' (assistant interactif)'). Changer les secrets du compte utilisé en fin de mission.")
        fi
    fi
    # Lancement local de base dans un terminal : le rôle est demandé, la détection sert de réponse par défaut.
    if [ -z "$role" ] && [ "$interactive" != 1 ] && [ "$remote" = 0 ] && [ -z "$from_snapshot" ] && [ "$collect_only" != 1 ] \
        && [ "${M[LOADED]}" != 1 ] && [ -t 2 ] && { : < /dev/tty; } 2>/dev/null; then
        local gui det=2 ans; gui=$(c_graphical) && det=1
        say "Rôle de cette machine ($( [ "$det" = 1 ] && echo "environnement graphique détecté ($gui) : poste de travail" || echo 'aucun environnement graphique détecté : serveur')) :"
        say "  1) Poste de travail"
        say "  2) Serveur"
        while :; do
            printf 'Choix [%s] : ' "$det" >&2
            read -r ans < /dev/tty || ans=''
            ans=${ans:-$det}
            case "$ans" in 1) role=workstation; break ;; 2) role=server; break ;; esac
        done
        ROLE_OPT=$role; ROLE_OPT_ORIGIN="Déclaré par l'opérateur"
    fi
    # Intégrité du paquet (avertissement)
    local manifest="$HSF_ROOT/../HSF.sha256"
    if [ -r "$manifest" ]; then
        local bad
        bad=$(cd "$HSF_ROOT/.." && grep -E '  Linux/' HSF.sha256 | sha256sum -c --quiet 2>/dev/null | sed 's/: FAILED.*//' | paste -sd, -)
        [ -n "$bad" ] && warnings+=("Intégrité du paquet : fichiers modifiés : $bad")
    else
        warnings+=("Manifeste HSF.sha256 absent : intégrité non vérifiable")
    fi
    if [ "$collect_only" != 1 ] && selection_partial; then
        warnings+=("Sélection partielle : ${#SEL_IDX[@]} règles sur ${#R_ID[@]} évaluées ($(selection_desc)). Score, couverture et indices ne portent que sur cette sélection ; l'instantané reste complet et peut être réévalué avec une autre sélection.")
    fi

    # --- Dossier de sortie et journal
    RUN_ID="HSF-$(date +%Y%m%d-%H%M%S)-$(head -c2 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    local started; started=$(date '+%Y-%m-%d %H:%M')
    if [ -z "$outdir" ]; then
        local base="$HOME/.local/share/ataraxie"; [ "$is_root" = 1 ] && base=/var/lib/ataraxie
        outdir="$base/$(printf '%s' "${M[CLIENT]}" | tr -c 'A-Za-z0-9._-' _)/$(printf '%s' "${M[MISSION_REFERENCE]}" | tr -c 'A-Za-z0-9._-' _)/$RUN_ID"
    fi
    mkdir -p "$outdir" || die HSF.CORE.012 "Dossier de sortie impossible à créer : $outdir"
    chmod 700 "$outdir"
    journal_start "$outdir/journal.jsonl" "$RUN_ID"
    local operator; operator="$(id -un 2>/dev/null)@$(hostname 2>/dev/null)"
    journal Audit Run.Start '' '' "Exécution $RUN_ID : profil $profile, $( [ "${M[LOADED]}" = 1 ] && echo "mission ${M[MISSION_REFERENCE]}" || echo "sans fiche de mission")" "{\"Version\":\"$HSF_VERSION\",\"CatalogSha256\":\"$catalog_sha\",\"Operator\":$(json_esc "$operator"),\"Referentials\":$(json_esc "$SELECTED"),\"Authorization\":$(json_esc "${M[AUTHORIZATION_PRIVILEGED]}"),\"Selection\":$(selection_json "$sel_origin"),\"WizardCommand\":$(json_esc "$WIZARD_CMD")}"
    local w; for w in "${warnings[@]+"${warnings[@]}"}"; do journal Warning Run.Warning '' '' "$w" null; done

    # --- Instantanés
    local snapdir="$outdir/snapshot" failures='' failed=0
    local -a snaps=()
    if [ -n "$from_snapshot" ]; then
        local d
        for d in "$from_snapshot"/*/; do
            d=${d%/}; [ -r "$d/facts.tsv" ] || continue
            if ! (cd "$d" && sha256sum -c --quiet manifest.sha256 >/dev/null 2>&1); then
                journal Error Snapshot.Integrity "$(basename "$d")" '' "Instantané modifié depuis la collecte : $d" null
                failures+="${failures:+,}{\"Host\":$(json_esc "$(basename "$d")"),\"Error\":\"Empreinte de l'instantané incorrecte (HSF.SNAP.002)\"}"; failed=$((failed + 1)); continue
            fi
            snaps+=("$d")
        done
        journal Info Snapshot.Loaded '' '' "${#snaps[@]} instantanés chargés depuis $from_snapshot" null
    else
        local lst; lst=$(catalog_lists)
        mkdir -p "$snapdir"
        if [ "$remote" = 0 ]; then
            local hn; hn=$(hostname 2>/dev/null | tr -d '\n' | tr -c 'A-Za-z0-9._-' _)
            journal Info Collect.Start "$hn" '' "Collecte locale" null
            IFS='|' read -r l1 l2 l3 l4 <<< "$lst"
            hsf_collect "$snapdir/$hn" "$l1" "$l2" "$l3" "$l4" "$quick" < /dev/null
            snaps+=("$snapdir/$hn")
            journal Info Collect.Done "$hn" '' "Instantané collecté : $hn ($(grep -c . "$snapdir/$hn/errors.tsv") limites de collecte)" null
        else
            local -a targets=()
            [ -n "$hosts" ] && IFS=',' read -r -a targets <<< "$hosts"
            if [ -n "$hosts_file" ]; then
                while IFS= read -r w || [ -n "$w" ]; do w=${w%%#*}; w=${w// /}; [ -n "$w" ] && targets+=("$w"); done < "$hosts_file"
            fi
            local t ssh_opts=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=30)
            [ -n "$identity" ] && ssh_opts+=(-i "$identity")
            [ -n "$ssh_port" ] && ssh_opts+=(-p "$ssh_port")
            local prefix=''; [ "$use_sudo" = 1 ] && prefix='sudo -n '
            for t in "${targets[@]}"; do
                if ! match_any "$t" "${M[SCOPE_HOSTS]}"; then
                    journal Warning Scope.Refused "$t" '' "Hôte hors du périmètre de la mission, ignoré (HSF.CORE.008) : $t" null
                    failures+="${failures:+,}{\"Host\":$(json_esc "$t"),\"Error\":\"Hors périmètre de la mission (HSF.CORE.008)\"}"; failed=$((failed + 1)); continue
                fi
                local dest=$t; [ -n "$ssh_user" ] && dest="$ssh_user@$t"
                local tmpt="$snapdir/.$t.tar" target_dir="$snapdir/$(printf '%s' "$t" | tr -c 'A-Za-z0-9._-' _)"
                journal Info Collect.Start "$t" '' "Collecte SSH sur $t" null
                if ssh "${ssh_opts[@]}" "$dest" "${prefix}bash -s -- --collect-stdout --lists '$lst' $( [ "$quick" = 1 ] && echo --quick)" < "$HSF_SELF" > "$tmpt" 2> "$tmpt.err"; then
                    # Archive venant d'un hôte audité : donnée non fiable, vérifiée avant extraction.
                    if tar -tvf "$tmpt" 2>/dev/null | awk '{print substr($1,1,1), $NF}' | grep -vE '^(- \./[A-Za-z0-9._-]+|d \./)$' | grep -q .; then
                        journal Error Collect.Failed "$t" '' "Archive refusée (contenu inattendu) : $t" null
                        failures+="${failures:+,}{\"Host\":$(json_esc "$t"),\"Error\":\"Archive de collecte refusée (contenu inattendu)\"}"; failed=$((failed + 1))
                    else
                        mkdir -p "$target_dir" && tar -xf "$tmpt" -C "$target_dir" --no-same-owner --no-same-permissions 2>/dev/null
                        if [ -r "$target_dir/facts.tsv" ]; then snaps+=("$target_dir"); journal Info Collect.Done "$t" '' "Instantané collecté : $t" null
                        else failures+="${failures:+,}{\"Host\":$(json_esc "$t"),\"Error\":\"Instantané incomplet\"}"; failed=$((failed + 1)); fi
                    fi
                else
                    local em; em=$(head -c 300 "$tmpt.err" | tr '\n' ' ')
                    journal Error Collect.Failed "$t" '' "Collecte impossible sur $t : ${em:-erreur SSH}" null
                    failures+="${failures:+,}{\"Host\":$(json_esc "$t"),\"Error\":$(json_esc "${em:-erreur SSH}")}"; failed=$((failed + 1))
                fi
                rm -f "$tmpt" "$tmpt.err"
            done
        fi
        if [ "$collect_only" = 1 ]; then
            journal Audit Run.End '' '' "Collecte seule terminée : ${#snaps[@]} instantanés dans $snapdir" null
            echo "$outdir"; return 0
        fi
    fi

    # --- Évaluation
    exceptions_load "${exc_file:-${M[EXCEPTIONS_FILE]}}"
    local xr; for xr in "${X_REJECTED[@]+"${X_REJECTED[@]}"}"; do local pb=${xr#*|}; pb=${pb//;/, }; warnings+=("Dérogation rejetée (${xr%%|*}) : $pb"); journal Warning Exception.Rejected '' "${xr%%|*}" "Dérogation rejetée : $pb" null; done
    CSV_OUT=''; PLAN_OPS=''; PLAN_N=0; SUMMARY_ROWS=''; HOST_SECTIONS=''
    local hosts_json='' sn nh=0 maxscore=0 covsum=0
    for sn in "${snaps[@]+"${snaps[@]}"}"; do
        snapshot_load "$sn"
        evaluate_host
        hosts_json+="${hosts_json:+,}$HOST_JSON"
        nh=$((nh + 1)); [ "$H_SCORE" -gt "$maxscore" ] && maxscore=$H_SCORE
        covsum=$(awk -v a="$covsum" -v b="$H_COVERAGE" 'BEGIN{print a+b}')
        journal Info Evaluate.Host "$H_NAME" '' "$H_NAME : score $H_SCORE, $H_NC écarts, $H_NE non évalués, couverture $H_COVERAGE %" null
    done
    local avgcov=0; [ "$nh" -gt 0 ] && avgcov=$(awk -v s="$covsum" -v n="$nh" 'BEGIN{printf "%.1f", s/n}')
    local warn_json='' rej_json='' valid_json=''
    for w in "${warnings[@]+"${warnings[@]}"}"; do warn_json+="${warn_json:+,}$(json_esc "$w")"; done
    for xr in "${X_REJECTED[@]+"${X_REJECTED[@]}"}"; do
        local pj='' p; local -a pa; IFS=';' read -r -a pa <<< "${xr#*|}"
        for p in "${pa[@]}"; do pj+="${pj:+,}$(json_esc "$p")"; done
        rej_json+="${rej_json:+,}{\"RuleId\":$(json_esc "${xr%%|*}"),\"Problems\":[$pj]}"
    done
    for xr in "${X_RULE[@]+"${X_RULE[@]}"}"; do valid_json+="${valid_json:+,}$(json_esc "$xr")"; done
    local sel_json; sel_json=$(json_list "$SELECTED"); sel_json=${sel_json#[}; sel_json=${sel_json%]}

    {
        printf '{"SchemaVersion":"%s",' "$HSF_SCHEMA"
        printf '"Tool":{"Name":"Ataraxie","Platform":"Linux","Version":"%s","CatalogVersion":"%s","CatalogSha256":"%s","Rules":%d},' "$HSF_VERSION" "${HSF_CATALOG_VERSION:-}" "$catalog_sha" "${#R_ID[@]}"
        printf '"Run":{"RunId":"%s","Started":"%s","Ended":"%s","ExecutionProfile":"%s","Mode":"%s","Operator":%s,"Machine":%s,"Controls":[%s],"Selection":%s},' "$RUN_ID" "$started" "$(date '+%Y-%m-%d %H:%M')" "${profile^}" "$( [ -n "$from_snapshot" ] && echo Offline || echo Audit)" "$(json_esc "$operator")" "$(json_esc "$(hostname 2>/dev/null)")" "${controls%,}" "$(selection_json "$sel_origin")"
        printf '"Mission":{"Client":%s,"MissionReference":%s,"Mandate":%s,"AuthorizedProfile":%s,"Authorization":%s,"Referentials":[%s],"Level":%s,"AnssiLevel":%s,"CisLevel":%s,"HostRole":%s,"Thresholds":{"MaxDaysSinceUpdate":%s}},' \
            "$(json_esc "${M[CLIENT]}")" "$(json_esc "${M[MISSION_REFERENCE]}")" "$(json_esc "${M[MANDATE]}")" "$(json_esc "${M[AUTHORIZED_PROFILE]^}")" "$(json_esc "${M[AUTHORIZATION_PRIVILEGED]}")" "$sel_json" "$(json_esc "${M[LEVEL]:-}")" "$(json_esc "${M[ANSSI_LEVEL]}")" "$(json_esc "${M[CIS_LEVEL]}")" "$(json_esc "${M[HOST_ROLE]}")" "${M[MAX_DAYS_SINCE_UPDATE]}"
        printf '"Summary":{"Hosts":%d,"Failed":%d,"MaxScore":%d,"AverageCoverage":%s},' "$nh" "$failed" "$maxscore" "$avgcov"
        printf '"Warnings":[%s],"Failures":[%s],"Exceptions":{"Valid":[%s],"Rejected":[%s]},' "$warn_json" "$failures" "$valid_json" "$rej_json"
        printf '"Hosts":[%s]}\n' "$hosts_json"
    } > "$outdir/results.json"

    {
        printf '\xEF\xBB\xBF'
        printf 'Hote;Role;Distribution;Regle;Intitule;Categorie;Severite;Statut;Base;Cause;Observe;Origine'
        printf ';ANSSI_Reference;ANSSI_Attendu;ANSSI_Verdict;CIS_Reference;CIS_Attendu;CIS_Verdict;STIG_Reference;STIG_Attendu;STIG_Verdict;HSF_Attendu;Derogation;Remediation\n'
        printf '%s' "$CSV_OUT"
    } > "$outdir/findings.csv"

    printf '{"SchemaVersion":"%s","RunId":"%s","Kind":"HostHardeningRemediation","Platform":"Linux","Warning":"Plan généré en lecture seule : aucune opération n'"'"'a été appliquée. Appliquer par la gestion de configuration (Ansible, Puppet, Salt), sur un pilote d'"'"'abord.","Operations":[%s]}\n' "$HSF_SCHEMA" "$RUN_ID" "$PLAN_OPS" > "$outdir/remediation-plan.json"

    [ "$nohtml" = 1 ] || write_html "$outdir/report.html" "$started" "$nh" "$failed" "$maxscore" "$avgcov" "$catalog_sha" "$operator"
    journal Audit Run.End '' '' "Exécution terminée : $nh hôtes évalués, $failed en échec, score max $maxscore. Sorties : $outdir" null
    printf 'RunId=%s\nSortie=%s\nHotes=%s\nEchecs=%s\nScoreMax=%s\nCouvertureMoyenne=%s\n' "$RUN_ID" "$outdir" "$nh" "$failed" "$maxscore" "$avgcov"
}

write_html() {
    local file=$1 started=$2 nh=$3 failed=$4 maxscore=$5 avgcov=$6 sha=$7 operator=$8 k
    {
        cat <<'EOF'
<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ataraxie - rapport d'audit Linux</title>
<style>
:root{--bg:#eef1f3;--surface:#fff;--ink:#17222b;--muted:#55636e;--line:#c9d1d7;--focus:#2f5da8;--ok:#1f6b45;--ko:#a3261e;--exc:#7a5200;--ne:#55636e;--na:#6d7882;--t-essentiel:#e3c56b;--t-standard:#b9824a;--t-renforce:#7a4a8c;--t-eleve:#2f5da8;--t-maximal:#22384f;--r-low:#1f6b45;--r-mid:#9a6200;--r-high:#a3261e;--font:"Segoe UI Variable Text","Segoe UI","SF Pro Text",-apple-system,Cantarell,"Noto Sans",Ubuntu,sans-serif;--font-display:"Segoe UI Variable Display","Segoe UI","SF Pro Display",-apple-system,Cantarell,"Noto Sans",sans-serif}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 var(--font);color:var(--ink);background:var(--bg)}a{color:var(--focus)}:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.temper{display:grid;grid-template-columns:repeat(5,1fr);height:8px}.temper span:nth-child(1){background:var(--t-essentiel)}.temper span:nth-child(2){background:var(--t-standard)}.temper span:nth-child(3){background:var(--t-renforce)}.temper span:nth-child(4){background:var(--t-eleve)}.temper span:nth-child(5){background:var(--t-maximal)}
header{background:var(--ink);color:#fff;padding:22px 32px 24px}header .product{margin:0 0 2px;color:#c3ccd3;font-weight:600}header h1{margin:0 0 6px;font:650 1.75rem/1.2 var(--font-display)}header .ctx{margin:0;color:#dfe6eb;max-width:80ch}
main{max-width:1280px;margin:0 auto;padding:8px 32px 48px}section{border-top:2px solid var(--ink);padding:18px 0 22px;margin-top:24px}
h2{font:650 1.25rem/1.3 var(--font-display);margin:0 0 12px}h3{font:650 1.0625rem/1.3 var(--font-display);margin:18px 0 8px}
.brief-grid{display:grid;grid-template-columns:2fr 1fr 1fr 1fr;background:var(--surface);border:1px solid var(--line)}.brief-grid>div{padding:16px 18px;border-left:1px solid var(--line)}.brief-grid>div:first-child{border-left:0}
.k{margin:0;color:var(--muted);font-size:.875rem}.v{margin:4px 0 0;font-size:1.0625rem}.v b{font:650 1.75rem/1.1 var(--font-display)}.note{margin:6px 0 0;color:var(--muted);font-size:.8125rem}
.gauge{height:10px;background:#dde3e7;margin-top:10px}.gauge span{display:block;height:100%;background:var(--rc)}.risk.low{--rc:var(--r-low)}.risk.mid{--rc:var(--r-mid)}.risk.high{--rc:var(--r-high)}.risk .v span{color:var(--rc);font-weight:650}
.chip{display:inline-block;width:14px;height:14px;background:var(--c,#c9d1d7);border:1px solid rgba(0,0,0,.25);vertical-align:-1px;margin-right:8px}
table{border-collapse:collapse;width:100%;background:var(--surface)}th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}th{background:#dde3e7;font-weight:650}
.kv td:first-child{color:var(--muted);width:260px}.num{text-align:right;font-variant-numeric:tabular-nums}
.st{font-weight:650;white-space:nowrap}.Compliant{color:var(--ok)}.NonCompliant{color:var(--ko)}.Exception{color:var(--exc)}.NotEvaluated{color:var(--ne)}.NotApplicable{color:var(--na)}
.mx td.idx-hi{background:#e3efe7}.mx td.idx-mid{background:#f7ecd2}.mx td.idx-lo{background:#f4dcd9}.mbar{display:inline-block;width:90px;height:8px;background:#dde3e7;vertical-align:1px;margin-right:6px}.mbar span{display:block;height:100%;background:var(--rc)}.mx .risk b{color:var(--rc)}
.ref{font-size:.8125rem;color:var(--muted)}.ref b{color:var(--ink)}.pill{display:inline-block;padding:1px 8px;border:1px solid var(--line);background:var(--surface);font-size:.8125rem;font-weight:500;vertical-align:3px}
section.warn{background:#fbf1dc;border-top-color:var(--r-mid);padding:16px 18px}details{margin:10px 0}details summary{cursor:pointer;font-weight:650;padding:6px 0}small{color:var(--muted)}
@media (max-width:820px){header{padding:18px 16px}main{padding:4px 16px 40px}.brief-grid{grid-template-columns:1fr 1fr}.brief-grid>div:first-child{grid-column:1/-1}.brief-grid>div{border-left:0;border-top:1px solid var(--line)}.brief-grid>div:first-child{border-top:0}.kv td:first-child{width:auto}table{display:block;overflow-x:auto}}
@media print{body{background:#fff}header{color:#000;background:#fff;border-bottom:2px solid #000}header .product,header .ctx{color:#333}}
</style></head><body>
EOF
        local ctx band bandfr lvlkey lvlname chip=''
        if [ "${M[LOADED]}" = 1 ]; then ctx="${M[CLIENT]}, mission ${M[MISSION_REFERENCE]}."; else ctx='Audit libre, sans fiche de mission.'; fi
        ctx+=" Réalisé le $started, profil $( [ "$PROFILE_LABEL" = privileged ] && echo Privilégié || echo Standard)."
        printf '<div class="temper" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span></div><header><p class="product">Ataraxie</p><h1>Rapport d'"'"'audit Linux</h1><p class="ctx">%s</p></header><main>' "$(html_esc "$ctx")"
        if [ "$maxscore" -eq 0 ]; then band=low; bandfr='aucun écart'; elif [ "$maxscore" -lt 15 ]; then band=low; bandfr='risque faible'; elif [ "$maxscore" -lt 40 ]; then band=mid; bandfr='risque modéré'; else band=high; bandfr='risque élevé'; fi
        lvlkey=${M[LEVEL]:-}
        case "$lvlkey" in essentiel) lvlname=Essentiel ;; standard) lvlname=Standard ;; renforce) lvlname=Renforcé ;; eleve) lvlname=Élevé ;; maximal) lvlname=Maximal ;;
            *) if [ "${M[LOADED]}" = 1 ]; then lvlkey=''; lvlname='Fixé par la fiche de mission'; else lvlkey=standard; lvlname='Standard (par défaut)'; fi ;; esac
        [ -n "$lvlkey" ] && chip=" style=\"--c:var(--t-$lvlkey)\""
        printf '<section aria-labelledby="brief-h"><h2 id="brief-h">En bref</h2><div class="brief-grid"><div class="risk %s"><p class="k">Score de risque le plus élevé</p><p class="v"><b>%s</b> sur 100, <span>%s</span></p><div class="gauge" role="img" aria-label="%s sur 100"><span style="width:%s%%"></span></div><p class="note">Plus le score est haut, plus il y a à faire. Il reflète la famille de contrôles la plus exposée.</p></div>' "$band" "$maxscore" "$bandfr" "$maxscore" "$maxscore"
        printf '<div><p class="k">Niveau d'"'"'audit</p><p class="v"><span class="chip"%s></span>%s</p><p class="note">Tout est vérifié ; chaque constat indique ce qu'"'"'exige chaque référentiel.</p></div>' "$chip" "$lvlname"
        printf '<div><p class="k">Machines évaluées</p><p class="v"><b>%s</b></p><p class="note">%s non collectée(s)</p></div>' "$nh" "$failed"
        printf '<div><p class="k">Couverture moyenne</p><p class="v"><b>%s %%</b></p><p class="note">Part des contrôles applicables qui ont pu être évalués.</p></div></div></section>' "$avgcov"
        printf '<section><h2>Détails de l'"'"'exécution</h2><table class="kv">'
        printf '<tr><td>Référentiels retenus pour le statut</td><td>%s</td></tr><tr><td>Niveau ANSSI visé / niveau CIS</td><td>%s / L%s (rôle %s)</td></tr>' "$(html_esc "${SELECTED//,/, }")" "${M[ANSSI_LEVEL]}" "${M[CIS_LEVEL]}" "${M[HOST_ROLE]/auto/détecté par hôte}"
        printf '<tr><td>Contrôles évalués</td><td>%s</td></tr>' "$( selection_partial && printf '<b>Sélection partielle</b> : %s règles sur %s (%s)' "${#SEL_IDX[@]}" "${#R_ID[@]}" "$(html_esc "$(selection_desc)")" || printf 'Toutes les règles du catalogue (%s)' "${#R_ID[@]}")"
        printf '<tr><td>Catalogue</td><td>%s règles, version %s, SHA-256 %s</td></tr><tr><td>Exécution</td><td>%s, RunId %s</td></tr></table>' "${#R_ID[@]}" "${HSF_CATALOG_VERSION:-}" "$sha" "$(html_esc "$operator")" "$RUN_ID"
        printf '<h3>Indice de conformité par référentiel</h3><p><small>Chaque référentiel est évalué séparément, avec ses propres valeurs attendues et, pour le CIS et le STIG, la numérotation propre à chaque distribution. Les indices ne sont jamais fusionnés et ne valent pas certification.</small></p>'
        printf '<table><tr><th>Hôte</th><th>Distribution</th><th>Rôle</th><th class="num">Score</th><th class="num">Couverture</th><th class="num">ANSSI</th><th class="num">CIS</th><th class="num">STIG</th><th class="num">Écarts</th><th class="num">Non évalués</th></tr>%s</table></section>' "$SUMMARY_ROWS"
        printf '%s' "$HOST_SECTIONS"
        printf '<section><h2>Méthode et sources</h2><ul><li>Statut d'"'"'une règle : non conforme si un des référentiels retenus applicable à l'"'"'hôte est en écart ; à défaut de référentiel, comparaison à la cible propre d'"'"'Ataraxie (bonne pratique, jamais présentée comme officielle).</li>'
        printf '<li>Précision : <i>Exacte</i> si le document fixe le paramètre et la valeur ; <i>Thematique</i> si la valeur attendue est un choix d'"'"'Ataraxie sur un sujet que le document traite.</li>'
        printf '<li>Identifiants ANSSI, CIS et STIG relevés dans ComplianceAsCode ; pour le CIS, seuls le numéro, le niveau et l'"'"'intitulé court sont repris.</li>'
        printf '<li>Score : par catégorie, somme des points des écarts (Critical 40, High 15, Medium 5, Low 1), plafonnée à 100 ; score de l'"'"'hôte = catégorie la plus exposée.</li></ul><table><tr><th>Document</th><th>Version</th><th>Source</th></tr>'
        for k in $(printf '%s\n' "${!DOC_TITLE[@]}" | sort); do
            printf '<tr><td>%s<br><small>%s</small></td><td>%s</td><td><a href="%s">%s</a></td></tr>' "$(html_esc "$k")" "$(html_esc "${DOC_TITLE[$k]}")" "$(html_esc "${DOC_VERSION[$k]}")" "$(html_esc "${DOC_URL[$k]}")" "${DOC_SOURCE[$k]}"
        done
        printf '</table></section></main></body></html>\n'
    } > "$file"
}

PROFILE_LABEL=standard
# Chargé comme bibliothèque par hsf-linux-harden.sh : fonctions seulement.
[ -n "${HSF_AS_LIBRARY:-}" ] && return 0
main "$@" < /dev/null
exit $?
