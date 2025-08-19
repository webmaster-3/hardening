# 🛡️ Hardening Básico para Ubuntu

Script de **hardening** para servidores **Ubuntu** que aplica buenas prácticas de seguridad de forma rápida, segura e **idempotente**.

El objetivo es permitir que cualquiera refuerce un servidor en minutos con configuraciones mantenibles.

---

## 🔧 ¿Qué hace el script?

- **Firewall (UFW con IPv4/IPv6)**
  - Políticas seguras por defecto (deny incoming / allow outgoing).
  - *Rate-limit* para SSH.
  - Opción de restringir SSH por IP/CIDR.
  - Habilita automáticamente HTTP (80) y HTTPS (443).

- **Fail2ban**
  - Bloquea fuerza bruta en SSH.
  - Baneos incrementales según reincidencia.

- **SSH (drop-in seguro)**
  - Configura `/etc/ssh/sshd_config.d/zzz-hardening.conf` (no toca el archivo principal).
  - Permite cambiar el puerto SSH.
  - Deshabilita login por contraseña si existen claves válidas.
  - Deshabilita `PermitRootLogin`.

- **Actualizaciones automáticas (unattended-upgrades)**
  - Instala actualizaciones de seguridad y del sistema.
  - Limpia dependencias y kernels antiguos.
  - Reinicios automáticos a las 03:00.
  - Opción de notificación por correo en caso de error.

- **MySQL/MariaDB**
  - Restringe `bind-address` a `127.0.0.1`.

- **Auditoría final**
  - Muestra configuración activa de UFW, SSH y Fail2ban.

---

## ⚙️ Variables opcionales

(Exporta antes de ejecutar para personalizar el comportamiento)

```bash
export SSH_PORT=2222
export ALLOW_SSH_FROM="1.2.3.4/32,2001:db8::/32"
export HARDEN_MYSQL=true
export FORCE_DISABLE_PASSWORD=true
export KEEP_OLD_SSH_PORT_TEMP=true
```

---

## 🚀 Instalación y uso

1) Clona este repositorio:

```bash
git clone https://github.com/usuario/hardening-ubuntu.git
cd hardening-ubuntu
```

2) Da permisos de ejecución:

```bash
chmod +x hardening.sh
```

3) (Opcional) Personaliza variables:

```bash
export SSH_PORT=2222
export ALLOW_SSH_FROM="any"
```

4) Ejecuta:

```bash
./hardening.sh
```

---

## ✅ Requisitos

- Ubuntu **20.04+**  
- Usuario con privilegios `sudo`

---

## 📌 Notas importantes

- Si existen claves en `~/.ssh/authorized_keys`, el script **deshabilita** el login por contraseña automáticamente (a menos que lo fuerces con `FORCE_DISABLE_PASSWORD=false`).  
- Si cambias el puerto SSH, puedes mantener **temporalmente** el 22 abierto con `KEEP_OLD_SSH_PORT_TEMP=true` hasta confirmar acceso por el nuevo puerto.  
- El script es **idempotente**: puedes ejecutarlo varias veces sin problemas.  

---

## 🤝 Contribuciones

¡Las PRs son bienvenidas! Abre un *issue* para sugerencias, bugs o ideas de mejora.
