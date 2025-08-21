#!/usr/bin/env bash
set -euo pipefail

# ===========================
# Hardening básico para Ubuntu
# ===========================
# - UFW (IPv4/IPv6), rate-limit SSH, CIDR allow-list opcional
# - fail2ban (ban incremental)
# - SSH drop-in (no toca sshd_config principal)
# - unattended-upgrades (security + updates)
# - MySQL/MariaDB bind a 127.0.0.1
#
# Variables opcionales (export antes de ejecutar):
#   SSH_PORT=22
#   ALLOW_SSH_FROM="any"            # CSV IP/CIDR, p.ej. "1.2.3.4/32, 2001:db8::/32" o "any"
#   HARDEN_MYSQL=true               # true/false
#   FORCE_DISABLE_PASSWORD=false    # true = forzar PasswordAuthentication no
#   KEEP_OLD_SSH_PORT_TEMP=false    # true = abre 22/tcp temporal si cambiás puerto

log(){ printf '%s\n' "$*"; }
warn(){ printf '[WARN] %s\n' "$*"; }
err(){ printf '[ERR] %s\n' "$*" >&2; }

# Defaults seguros
: "${SSH_PORT:=2222}"
: "${ALLOW_SSH_FROM:=any}"
: "${HARDEN_MYSQL:=true}"
: "${FORCE_DISABLE_PASSWORD:=true}"
: "${KEEP_OLD_SSH_PORT_TEMP:=false}"

# Validar puerto
if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || (( SSH_PORT < 1 || SSH_PORT > 65535 )); then
  warn "SSH_PORT inválido ($SSH_PORT). Uso 22."
  SSH_PORT=22
fi

# Paquetes base
log "Actualizando paquetes e instalando dependencias…"
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
sudo apt-get install -y openssh-server ufw fail2ban unattended-upgrades needrestart

# needrestart: reinicio automático de servicios
log "Configurando needrestart (auto-restart de servicios)…"
NEEDRESTART_CONF="/etc/needrestart/needrestart.conf"
if grep -q '^\$nrconf{restart}' "$NEEDRESTART_CONF" 2>/dev/null; then
  sudo sed -i "s/^\$nrconf{restart}.*/\$nrconf{restart} = 'a';/" "$NEEDRESTART_CONF"
else
  echo "\$nrconf{restart} = 'a';" | sudo tee -a "$NEEDRESTART_CONF" >/dev/null
fi


# Endurecer permisos ~/.ssh (evita lockout por permisos laxos)
if [[ -d "$HOME/.ssh" ]]; then chmod 700 "$HOME/.ssh" 2>/dev/null || true; fi
AUTHORIZED="$HOME/.ssh/authorized_keys"
if [[ -f "$AUTHORIZED" ]]; then chmod 600 "$AUTHORIZED" 2>/dev/null || true; fi

# Detectar claves del USUARIO ACTUAL (RSA/ED25519/ECDSA/FIDO)
DISABLE_PASSWORD_AUTH=false
if [[ "$FORCE_DISABLE_PASSWORD" == "true" ]]; then
  DISABLE_PASSWORD_AUTH=true
else
  if [[ -f "$AUTHORIZED" ]] && grep -qsE '(ssh-(rsa|ed25519)|ecdsa-sha2-|sk-(ssh|ecdsa)-)' "$AUTHORIZED"; then
    DISABLE_PASSWORD_AUTH=true
  else
    warn "Tu usuario no tiene claves en $AUTHORIZED; NO deshabilito passwords (a menos que FORCE_DISABLE_PASSWORD=true)."
  fi
fi

# ===========================
#           U F W
# ===========================
log "Configurando UFW…"

# Detectar estado actual (locale neutro) y asegurar IPv6
was_active="$(
  LANG=C sudo ufw status | grep -qiE '^\s*Status:\s*active\s*$' && echo yes || echo no
)"
need_reload=no
if sudo grep -q '^IPV6=' /etc/default/ufw; then
  if ! sudo grep -q '^IPV6=yes$' /etc/default/ufw; then
    sudo sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw || true
    need_reload=yes
  fi
else
  echo 'IPV6=yes' | sudo tee -a /etc/default/ufw >/dev/null
  need_reload=yes
fi
# Reaplicar si ya estaba activo o cambiamos IPV6
if [[ "$was_active" == "yes" || "$need_reload" == "yes" ]]; then
  sudo ufw --force disable
fi

# Políticas base
LANG=C sudo ufw default deny incoming
LANG=C sudo ufw default allow outgoing

# Helpers UFW
ufw_delete_matching() {
  local pattern="$1"
  while true; do
    local idx
    idx="$(LANG=C sudo ufw status numbered \
          | grep -Ei -- "$pattern" \
          | sed -n 's/^\[\s*\([0-9]\+\)\].*/\1/p' \
          | tail -n1)"
    [[ -z "$idx" ]] && break
    sudo ufw --force delete "$idx" || true
  done
}
ufw_add_if_missing() {
  local desc_regex="$1"; shift
  if ! LANG=C sudo ufw status | grep -Eiq -- "$desc_regex"; then
    sudo ufw "$@" || true
  fi
}

# Normalizar ALLOW_SSH_FROM vacío
if [[ -z "$ALLOW_SSH_FROM" ]]; then ALLOW_SSH_FROM="any"; fi

# 1) Rate-limit global SOLO si no restringís por IP
if [[ "$ALLOW_SSH_FROM" == "any" ]]; then
  ufw_add_if_missing "(^|[^0-9])limit[[:space:]]+${SSH_PORT}/tcp( |$)" insert 1 limit "${SSH_PORT}/tcp"
else
  ufw_delete_matching '(^|])\s+limit\s+.*\b'"${SSH_PORT}"'/tcp\b'
fi

# 2) SSH base (allow) para bootstrap
if [[ "$SSH_PORT" == "22" ]]; then
  if ! sudo ufw allow OpenSSH 2>/dev/null; then
    ufw_add_if_missing '(^| )22/tcp( |$)' allow 22/tcp
  fi
else
  ufw_add_if_missing '(^| )'"${SSH_PORT}"'/tcp( |$)' allow "${SSH_PORT}/tcp"
  if [[ "$KEEP_OLD_SSH_PORT_TEMP" == "true" ]]; then
    ufw_add_if_missing '(^| )22/tcp( |$)' allow 22/tcp
  fi
fi

# 3) HTTP/HTTPS explícitos
ufw_add_if_missing '(^| )80/tcp( |$)'  allow 80/tcp
ufw_add_if_missing '(^| )443/tcp( |$)' allow 443/tcp

# 4) Si restringís por IP/CIDR: reemplazar allows por "limit from …"
if [[ "$ALLOW_SSH_FROM" != "any" ]]; then
  IFS=',' read -r -a CIDRS <<< "$ALLOW_SSH_FROM"

  # Quitar allows genéricos (todos, v4/v6, puerto nuevo y 22 si temporal)
  if [[ "$SSH_PORT" == "22" ]]; then
    while LANG=C sudo ufw status numbered | grep -Eiq '(^|])\s+allow\s+.*\b22/tcp\b'; do
      ufw_delete_matching '(^|])\s+allow\s+.*\b22/tcp\b'
    done
    ufw_delete_matching '(^|])\s+allow\s+.*\bOpenSSH\b'
  else
    while LANG=C sudo ufw status numbered | grep -Eiq '(^|])\s+allow\s+.*\b'"${SSH_PORT}"'/tcp\b'; do
      ufw_delete_matching '(^|])\s+allow\s+.*\b'"${SSH_PORT}"'/tcp\b'
    done
    if [[ "$KEEP_OLD_SSH_PORT_TEMP" == "true" ]]; then
      while LANG=C sudo ufw status numbered | grep -Eiq '(^|])\s+allow\s+.*\b22/tcp\b'; do
        ufw_delete_matching '(^|])\s+allow\s+.*\b22/tcp\b'
      done
    fi
  fi

  # Crear limit-from por cada origen (idempotente)
  for c in "${CIDRS[@]}"; do
    c="$(echo "$c" | xargs)"; [[ -z "$c" || "$c" == "any" ]] && continue
    ufw_add_if_missing '(^|])\s+limit\s+from\s+'"$c"'\s+to\s+any\s+port\s+'"${SSH_PORT}"'\s+proto\s+tcp( |$)' \
      limit from "$c" to any port "$SSH_PORT" proto tcp
  done
fi

# 5) Enable
sudo ufw --force enable

# ===========================
#         fail2ban
# ===========================
log "Ajustando fail2ban…"
IGNORE_IPS="127.0.0.0/8 ::1"
if [[ "$ALLOW_SSH_FROM" != "any" ]]; then
  IFS=',' read -r -a CIDRS <<< "$ALLOW_SSH_FROM"
  for c in "${CIDRS[@]}"; do
    c="$(echo "$c" | xargs)"; [[ -z "$c" || "$c" == "any" ]] && continue
    IGNORE_IPS="$IGNORE_IPS $c"
  done
fi

sudo tee /etc/fail2ban/jail.local >/dev/null <<JAIL
[DEFAULT]
backend = systemd
banaction = ufw
findtime = 600
maxretry = 5
ignoreip = ${IGNORE_IPS}

[sshd]
enabled = true
JAIL

sudo tee /etc/fail2ban/jail.d/zzz-extra.conf >/dev/null <<'JAIL'
[DEFAULT]
bantime = 1h
bantime.increment = true
bantime.factor = 1.5
bantime.formula = bantime * (1 + failures / 6)
JAIL

if ! fail2ban-client -V | grep -qE '0\.11|1\.'; then
  warn "fail2ban < 0.11: ignorará bantime.increment/formula (ok)."
fi

sudo systemctl enable fail2ban
sudo systemctl restart fail2ban

# ===========================
#   unattended-upgrades
# ===========================
log "Activando unattended-upgrades…"
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'AUTO'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Verbose "1";
AUTO

sudo tee /etc/apt/apt.conf.d/50unattended-upgrades >/dev/null <<'U50'
Unattended-Upgrade::Origins-Pattern {
  "o=Ubuntu,a=${distro_codename}-security";
  "o=Ubuntu,a=${distro_codename}-updates";
  // Activa estas sólo si usas Ubuntu Pro/ESM:
  // "o=UbuntuESMApps";
  // "o=UbuntuESM";
};
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "03:00";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Mail "root";
Unattended-Upgrade::MailOnlyOnError "true";
U50
sudo systemctl restart unattended-upgrades || true
# Para correos: sudo apt-get install -y bsd-mailx postfix

# ===========================
#       SSH drop-in
# ===========================
log "Endureciendo SSH (drop-in)…"
SSH_SERVICE="ssh"
if systemctl list-unit-files | grep -q '^sshd\.service'; then SSH_SERVICE="sshd"; fi
sudo mkdir -p /etc/ssh/sshd_config.d
SSH_DROPIN="/etc/ssh/sshd_config.d/zzz-hardening.conf"

{
  echo "Port ${SSH_PORT}"
  if [[ "$DISABLE_PASSWORD_AUTH" == "true" ]]; then
    echo "PasswordAuthentication no"
  else
    echo "PasswordAuthentication yes"
  fi
  echo "ChallengeResponseAuthentication no"
  echo "PermitRootLogin no"
} | sudo tee "$SSH_DROPIN" >/dev/null

# Validar y recargar SSH
if command -v sshd >/dev/null 2>&1; then
  sudo sshd -t
elif [[ -x /usr/sbin/sshd ]]; then
  sudo /usr/sbin/sshd -t
fi
sudo systemctl reload "$SSH_SERVICE"

# ===========================
#    MySQL/MariaDB bind
# ===========================
if [[ "${HARDEN_MYSQL}" == "true" ]]; then
  log "Restringiendo MySQL/MariaDB a 127.0.0.1…"
  for CNF in /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/mariadb.conf.d/50-server.cnf; do
    [[ -f "$CNF" ]] || continue
    if grep -q '^\s*\[mysqld\]' "$CNF" && ! grep -q '^\s*bind-address\s*=' "$CNF"; then
      sudo awk '
        /^\s*\[mysqld\]/ && !i { print; print "bind-address = 127.0.0.1"; i=1; next }1
      ' "$CNF" | sudo tee "$CNF.tmp" >/dev/null && sudo mv "$CNF.tmp" "$CNF"
    else
      sudo sed -i 's/^\s*bind-address\s*=.*/bind-address = 127.0.0.1/' "$CNF" || true
      grep -q 'bind-address = 127.0.0.1' "$CNF" || echo "bind-address = 127.0.0.1" | sudo tee -a "$CNF" >/dev/null
    fi
  done
  sudo systemctl restart mysql 2>/dev/null || sudo systemctl restart mariadb 2>/dev/null || true
fi

# ===========================
#     Auditoría final
# ===========================
log "Resumen:"
echo "  SSH_PORT=${SSH_PORT}"
echo "  ALLOW_SSH_FROM=${ALLOW_SSH_FROM}"
echo "  HARDEN_MYSQL=${HARDEN_MYSQL}"
echo "  FORCE_DISABLE_PASSWORD=${FORCE_DISABLE_PASSWORD}"
echo
echo "UFW (status numbered):"
LANG=C sudo ufw status numbered || true
echo
echo "Fail2ban (sshd):"
sudo fail2ban-client status sshd || true
echo
echo "SSH efectivo (sshd -T):"
sudo sshd -T 2>/dev/null | grep -E '^(port|passwordauthentication|permitrootlogin) ' || true
echo

if [[ "$SSH_PORT" != "22" && "$KEEP_OLD_SSH_PORT_TEMP" == "true" && "$ALLOW_SSH_FROM" == "any" ]]; then
  warn "Probá YA: ssh -p ${SSH_PORT} <usuario>@<IP>. Si ok, cerrá 22/tcp: sudo ufw delete allow 22/tcp"
fi

log "Hardening completado ✅"
