"""Read-only Linux hardening checks. Each rule returns pass, fail or unknown."""
from dataclasses import dataclass, replace
from functools import cached_property
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import time

from cybermirror.core.checks import check

MODULE = "system_inspector"
CIS = ("CIS Distribution Independent Linux Benchmark",)
SSH_REF = ("CIS Distribution Independent Linux Benchmark", "https://www.openssh.com/manual.html")
KERNEL_REF = ("CIS Distribution Independent Linux Benchmark", "https://docs.kernel.org/admin-guide/sysctl/")
DEFAULT_SUID = frozenset({
    "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd", "/usr/bin/newgrp",
    "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
})
DEFAULT_SERVICE_ACCOUNTS = frozenset({"postgres", "sync", "shutdown", "halt"})
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "glusterfs", "fuse.sshfs", "sshfs"}
PRUNED_NAMES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".cache", ".cargo", "target"})
SENSITIVE_PORTS = frozenset({22, 23, 3389, 5432, 3306, 6379, 27017})
SENSITIVE_PROCESSES = frozenset({"sshd", "ssh", "sshd-session", "telnetd", "in.telnetd", "xrdp", "xvnc",
                                 "xtigervnc", "vncserver", "postgres", "postmaster", "mysqld", "mariadbd",
                                 "redis-server", "mongod"})


class Unknown(Exception):
    """A check could not establish the effective value."""


@dataclass(frozen=True)
class Rule:
    check_id: str
    subject: str
    severity: str
    confidence: str
    description: str
    remediation: str
    verify: str
    references: tuple[str, ...] = CIS
    privileged: bool = False
    profile: str = "basic"


def outcome(rule, target, status, evidence, confidence=None, remediation=None):
    return check(MODULE, target, rule.check_id, rule.subject, status,
                 title=rule.description, description=rule.description, severity=rule.severity,
                 evidence=evidence, detail=evidence, remediation=remediation or rule.remediation,
                 confidence=confidence or rule.confidence, verify=rule.verify, references=rule.references)


def evaluate(rule, target, context, function):
    if rule.privileged and not context.privileged:
        if rule.check_id == "sys.kernel.auditd" and not getattr(context.inspector.runner, "disabled_reason", None):
            missing = [name for name in ("auditd", "auditctl") if not context.inspector.runner.which(name)]
            if missing:
                return outcome(rule, target, "fail", ", ".join(missing) + " no está instalado o no se encuentra en las rutas del sistema")
        return outcome(rule, target, "unknown", "Se requieren privilegios de root")
    try:
        status, evidence, *confidence = function()
        if len(confidence) > 2 and confidence[2] is not None:
            rule = replace(rule, severity=confidence[2])
        return outcome(rule, target, status, evidence, confidence[0] if confidence else None,
                       confidence[1] if len(confidence) > 1 else None)
    except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return outcome(rule, target, "unknown", f"{type(exc).__name__}: {exc}")


class Context:
    def __init__(self, inspector, privileged, suid_allowlist=None, max_entries=250000, max_seconds=15.0,
                 service_allowlist=None, exclude_paths=(), listener_allowlist=None):
        self.inspector = inspector
        self.privileged = privileged
        self.allowlist = suid_allowlist
        self.max_entries = max_entries
        self.max_seconds = max_seconds
        self.service_allowlist = service_allowlist
        self.exclude_paths = exclude_paths
        self.listener_allowlist = listener_allowlist

    def read(self, path):
        with self.inspector._path(path).open("r", encoding="utf-8") as stream:
            content = stream.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise Unknown(f"Archivo demasiado grande: {path}")
        return content

    def command(self, args):
        if not self.inspector.runner.which(args[0]):
            raise Unknown(f"Herramienta no disponible: {args[0]}")
        proc = self.inspector.runner.run(args, timeout=self.inspector.timeout)
        if proc.returncode != 0:
            raise Unknown(f"{args[0]} terminó con código {proc.returncode}")
        return proc.stdout

    @property
    def ssh(self):
        if not hasattr(self, "_ssh_cached"):
            try:
                self._ssh_cached = self._read_ssh()
            except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
                self._ssh_cached = exc
        if isinstance(self._ssh_cached, Exception):
            raise self._ssh_cached
        return self._ssh_cached

    def _read_ssh(self):
        if not self.privileged:
            raise Unknown("Se requieren privilegios de root para la configuración efectiva de SSH")
        if self.inspector.runner.which("sshd"):
            text = self.command(["sshd", "-T"])
            values = {}
            for line in text.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2:
                    values[parts[0].lower()] = parts[1].strip().lower()
            return values, "high", set()
        values, conditional = self._read_ssh_file()
        return values, "medium", conditional

    def _read_ssh_file(self):
        # sshd's first obtained global value wins. Match blocks cannot be evaluated without -T.
        values, conditional, active, seen = {}, set(), True, set()

        def parse(logical, depth=0):
            nonlocal active
            if depth > 8 or logical in seen:
                raise Unknown("Inclusiones SSH cíclicas o demasiado profundas")
            seen.add(logical)
            text = self.read(logical)
            for line in text.splitlines():
                try:
                    tokens = shlex.split(line, comments=True)
                except ValueError as exc:
                    raise Unknown(f"Directiva SSH inválida en {logical}") from exc
                if not tokens:
                    continue
                if "=" in tokens[0]:
                    key, first = tokens[0].split("=", 1)
                    arguments = ([first] if first else []) + tokens[1:]
                else:
                    key, arguments = tokens[0], tokens[1:]
                    if arguments and arguments[0].startswith("="):
                        first = arguments[0][1:]
                        arguments = ([first] if first else []) + arguments[1:]
                if not key or not arguments:
                    raise Unknown(f"Directiva SSH inválida en {logical}")
                key, raw_value = key.lower(), " ".join(arguments)
                value = raw_value.lower()
                if key == "match":
                    active = False
                elif key == "include":
                    if not active:
                        raise Unknown("No se puede evaluar Include dentro de Match sin sshd -T")
                    if any(any(char.isspace() for char in arg) for arg in arguments):
                        raise Unknown("Include SSH con espacios no soportado")
                    for pattern in arguments:
                        if not pattern.startswith("/"):
                            pattern = "/etc/ssh/" + pattern
                        if ".." in Path(pattern).parts:
                            raise Unknown("Ruta Include SSH inválida")
                        parent = Path(pattern).parent
                        if any(char in str(parent) for char in "*?["):
                            raise Unknown("Include SSH con directorios dinámicos no soportado")
                        directory = self.inspector._path(str(parent))
                        try:
                            with os.scandir(directory) as entries:
                                names = sorted(entry.name for entry in entries if fnmatchcase(entry.name, Path(pattern).name))
                        except FileNotFoundError:
                            names = []
                        except OSError as exc:
                            raise Unknown(f"No se puede leer Include SSH {parent}: {exc}") from exc
                        for name in names:
                            parse(str(parent / name), depth + 1)
                elif active:
                    values.setdefault(key, value)
                else:
                    conditional.add(key)
        parse("/etc/ssh/sshd_config")
        return values, conditional

    @cached_property
    def accounts(self):
        rows = []
        for line in self.read("/etc/passwd").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) != 7 or not fields[2].isdigit():
                raise Unknown("Entrada inválida en /etc/passwd")
            rows.append(fields)
        if not rows:
            raise Unknown("/etc/passwd está vacío")
        return rows

    @cached_property
    def mounts(self):
        rows = []
        for line in self.read("/proc/mounts").splitlines():
            parts = line.split()
            if len(parts) < 4:
                raise Unknown("Entrada inválida en /proc/mounts")
            path = parts[1].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
            rows.append((path, parts[2], set(parts[3].split(","))))
        if not rows:
            raise Unknown("No hay información de montajes")
        return rows

    @property
    def walk(self):
        if not hasattr(self, "_walk_cached"):
            try:
                self._walk_cached = self._walk()
            except (Unknown, OSError, UnicodeError) as exc:
                self._walk_cached = exc
        if isinstance(self._walk_cached, Exception):
            raise self._walk_cached
        return self._walk_cached

    def _walk(self):
        if self.max_entries <= 0 or self.max_seconds <= 0:
            raise Unknown("Límite de recorrido inválido")
        mounts = self.mounts
        excluded = [path for path, kind, _ in mounts if kind in NETWORK_FS or kind.startswith("fuse.")]
        root = self.inspector.root or Path("/")
        root_devices = {}
        started = time.monotonic()
        count, visited, bad_suid, bad_dirs, incomplete = 0, 0, [], [], []
        if self.allowlist is None:
            allowlist = DEFAULT_SUID
        else:
            try:
                with Path(self.allowlist).open("r", encoding="utf-8") as stream:
                    text = stream.read(1024 * 1024 + 1)
                if len(text) > 1024 * 1024:
                    raise Unknown("Lista SUID demasiado grande")
                allowlist = set()
                for line in text.splitlines():
                    value = line.split("#", 1)[0].strip()
                    if value:
                        if not value.startswith("/") or ".." in Path(value).parts:
                            raise Unknown("Ruta inválida en la lista SUID")
                        allowlist.add(value)
            except (OSError, UnicodeError) as exc:
                raise Unknown(f"No se pudo leer la lista SUID: {exc}") from exc
        try:
            with os.scandir(root) as entries:
                libraries = sorted("/" + item.name for item in entries if item.name.startswith("lib"))
        except OSError as exc:
            raise Unknown(f"No se pueden enumerar las raíces /lib*: {exc}") from exc
        paths = ["/usr", "/bin", "/sbin", *libraries, "/opt", "/etc"]
        if self.inspector.profile == "deep":
            paths.extend(("/home", "/tmp", "/var/tmp"))
        stack = [(path, path) for path in reversed(paths)]
        while stack:
            logical, origin = stack.pop()
            if time.monotonic() - started >= self.max_seconds or count >= self.max_entries:
                pending = sorted({origin, *(source for _, source in stack)})
                incomplete.append(f"Límite de recorrido alcanzado: {count} entradas; raíces incompletas: {', '.join(pending)}")
                break
            if Path(logical).name in PRUNED_NAMES or any(
                logical == p or logical.startswith(p.rstrip("/") + "/") for p in (*excluded, *self.exclude_paths)
            ):
                continue
            try:
                if self.inspector.root is not None and (self.inspector.root / logical.lstrip("/")).is_symlink():
                    continue
                path = self.inspector._path(logical)
                info = path.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                incomplete.append(f"No se puede inspeccionar {logical}: {exc}")
                continue
            if stat.S_ISLNK(info.st_mode):
                continue
            if logical == origin:
                root_devices[origin] = info.st_dev
            if info.st_dev != root_devices.get(origin):
                continue
            count += 1
            visited += 1
            if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_ISUID | stat.S_ISGID) and logical not in allowlist:
                bad_suid.append(logical)
            if stat.S_ISDIR(info.st_mode):
                if info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX:
                    bad_dirs.append(logical)
                try:
                    with os.scandir(path) as iterator:
                        for entry in iterator:
                            if time.monotonic() - started >= self.max_seconds or count + len(stack) >= self.max_entries:
                                pending = sorted({origin, *(source for _, source in stack)})
                                incomplete.append(f"Límite de recorrido alcanzado: {count} entradas; raíces incompletas: {', '.join(pending)}")
                                stack.clear()
                                break
                            stack.append((logical.rstrip("/") + "/" + entry.name, origin))
                except OSError as exc:
                    incomplete.append(f"No se puede listar {logical}: {exc}")
        if not visited:
            incomplete.append("No hay rutas disponibles para recorrer")
        return bad_suid, bad_dirs, count, incomplete


SYSCTL_KEYS = {
    "kernel.randomize_va_space": (2, "eq"), "kernel.kptr_restrict": (1, "min"),
    "kernel.yama.ptrace_scope": (1, "min"), "net.ipv4.conf.all.rp_filter": (1, "min"),
    "net.ipv4.tcp_syncookies": (1, "eq"), "fs.suid_dumpable": (0, "eq"),
}
SYSCTL_VALUES = {
    "kernel.randomize_va_space": {0, 1, 2}, "kernel.kptr_restrict": {0, 1, 2},
    "kernel.yama.ptrace_scope": {0, 1, 2, 3}, "net.ipv4.conf.all.rp_filter": {0, 1, 2},
    "net.ipv4.tcp_syncookies": {0, 1, 2}, "fs.suid_dumpable": {0, 1, 2},
}


SSH_RULES = (
    Rule("sys.ssh.permit_root_login", "PermitRootLogin", "high", "high", "SSH permite acceso directo de root",
         "En /etc/ssh/sshd_config establezca PermitRootLogin no y recargue sshd según su procedimiento.", "sshd -T | grep '^permitrootlogin '", SSH_REF, True),
    Rule("sys.ssh.password_authentication", "PasswordAuthentication", "medium", "high", "SSH permite autenticación por contraseña",
         "En /etc/ssh/sshd_config establezca PasswordAuthentication no y recargue sshd tras verificar las claves.", "sshd -T | grep '^passwordauthentication '", SSH_REF, True),
    Rule("sys.ssh.empty_passwords", "PermitEmptyPasswords", "high", "high", "SSH permite contraseñas vacías",
         "En /etc/ssh/sshd_config establezca PermitEmptyPasswords no y recargue sshd.", "sshd -T | grep '^permitemptypasswords '", SSH_REF, True),
    Rule("sys.ssh.x11_forwarding", "X11Forwarding", "low", "high", "SSH permite reenvío X11",
         "En /etc/ssh/sshd_config establezca X11Forwarding no y recargue sshd.", "sshd -T | grep '^x11forwarding '", SSH_REF, True),
    Rule("sys.ssh.max_auth_tries", "MaxAuthTries", "low", "high", "SSH permite demasiados intentos de autenticación",
         "En /etc/ssh/sshd_config establezca MaxAuthTries 4 y recargue sshd.", "sshd -T | grep '^maxauthtries '", SSH_REF, True),
    Rule("sys.ssh.weak_algorithms", "algorithms", "high", "high", "SSH anuncia algoritmos criptográficos débiles",
         "En sshd_config configure Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com; MACs hmac-sha2-256-etm@openssh.com; KexAlgorithms curve25519-sha256. Compruebe compatibilidad con sshd -t antes de recargar.",
         "sshd -T | grep -E '^(ciphers|macs|kexalgorithms) '", SSH_REF, True),
)


def ssh_value(context, key, predicate):
    values, confidence, conditional = context.ssh
    if key in conditional:
        raise Unknown(f"La directiva {key} tiene condiciones Match no evaluadas")
    if key not in values:
        raise Unknown(f"No se pudo determinar el valor efectivo de {key}")
    value = values[key]
    allowed = {"permitrootlogin": {"yes", "no", "prohibit-password", "without-password", "forced-commands-only"},
               "passwordauthentication": {"yes", "no"}, "permitemptypasswords": {"yes", "no"},
               "x11forwarding": {"yes", "no"}}
    if key in allowed and value not in allowed[key]:
        raise Unknown(f"Valor no reconocido de {key}: {value}")
    try:
        passed = predicate(value)
    except ValueError as exc:
        raise Unknown(f"Valor inválido de {key}: {value}") from exc
    return ("pass" if passed else "fail", f"{key}={value}", confidence)


def ssh_algorithms(context):
    values, confidence, conditional = context.ssh
    keys = ("ciphers", "macs", "kexalgorithms")
    if any(key in conditional or key not in values for key in keys):
        raise Unknown("No se pudieron determinar todos los algoritmos efectivos")
    if confidence == "medium" and any(values[key].startswith(("+", "-", "^")) for key in keys):
        raise Unknown("No se puede resolver una lista relativa de algoritmos sin sshd -T")
    weak = [(key, name) for key in keys for name in values[key].split(",")
            if any(pattern in name for pattern in ("-cbc", "arcfour", "3des", "-md5", "-sha1"))]
    if not weak:
        return "pass", "Algoritmos débiles: ninguno", confidence
    broken = [(key, name) for key, name in weak if any(pattern in name for pattern in ("-cbc", "arcfour", "3des", "-md5"))
              or (key == "kexalgorithms" and "sha1" in name)]
    if broken:
        severity = "high"
        provenance = "algoritmo claramente débil"
    else:
        if confidence == "medium":
            configured, conditional = values, set()
        else:
            try:
                configured, conditional = context._read_ssh_file()
            except (Unknown, OSError, UnicodeError) as exc:
                raise Unknown(f"No se pudo determinar el origen de los algoritmos: {exc}") from exc
        if any(key in conditional for key, _ in weak):
            raise Unknown("No se puede determinar el origen por condiciones Match")
        explicit = any(key in configured for key, _ in weak)
        severity = "high" if explicit else "low"
        provenance = "configurado explícitamente" if explicit else "valor predeterminado"
    return "fail", "Algoritmos débiles (" + provenance + "): " + ", ".join(name for _, name in weak), confidence, None, severity


def ssh_results(ctx, target):
    predicates = (
        lambda: ssh_value(ctx, "permitrootlogin", lambda v: v in ("no", "without-password", "prohibit-password", "forced-commands-only")),
        lambda: ssh_value(ctx, "passwordauthentication", lambda v: v == "no"),
        lambda: ssh_value(ctx, "permitemptypasswords", lambda v: v == "no"),
        lambda: ssh_value(ctx, "x11forwarding", lambda v: v == "no"),
        lambda: ssh_value(ctx, "maxauthtries", lambda v: 1 <= int(v) <= 4),
        lambda: ssh_algorithms(ctx),
    )
    fallback = ctx.privileged and not ctx.inspector.runner.which("sshd")
    return [evaluate(replace(rule, confidence="medium") if fallback else rule, target, ctx, fn)
            for rule, fn in zip(SSH_RULES, predicates)]


FILE_RULES = (
    Rule("sys.ssh.directory_permissions", "/etc/ssh", "medium", "high", "Permisos inseguros en /etc/ssh",
         "Ejecute chmod 755 /etc/ssh y chown root:root /etc/ssh.", "stat -c '%a %U:%G' /etc/ssh", SSH_REF),
    Rule("sys.ssh.host_key_permissions", "/etc/ssh/ssh_host_*_key", "high", "high", "Permisos inseguros en claves privadas SSH",
         "Ejecute chmod 600 /etc/ssh/ssh_host_*_key y chown root:root /etc/ssh/ssh_host_*_key.",
         "stat -c '%a %U:%G' /etc/ssh/ssh_host_*_key", SSH_REF),
    Rule("sys.files.cron_permissions", "/etc/cron*", "high", "high", "Archivos de cron modificables por otros usuarios",
         "Para cada RUTA indicada ejecute chown root:root RUTA y chmod go-w RUTA.",
         "stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* 2>/dev/null", CIS, False, "standard"),
)


def ssh_directory(ctx):
    info = ctx.inspector._path("/etc/ssh").stat()
    mode = stat.S_IMODE(info.st_mode)
    return ("pass" if stat.S_ISDIR(info.st_mode) and not mode & 0o022 and info.st_uid == 0 else "fail",
            f"/etc/ssh modo {mode:04o}, uid {info.st_uid}")


def ssh_keys(ctx):
    directory = ctx.inspector._path("/etc/ssh")
    keys = sorted(path for path in directory.iterdir() if re.fullmatch(r"ssh_host_.*_key", path.name))
    if not keys:
        raise Unknown("No se encontraron claves privadas de host SSH")
    bad, evidence = [], []
    for path in keys:
        logical = "/etc/ssh/" + path.name
        info = ctx.inspector._path(logical).stat()
        mode = stat.S_IMODE(info.st_mode)
        evidence.append(f"{logical}: {mode:04o} uid={info.st_uid}")
        if not stat.S_ISREG(info.st_mode) or mode & 0o077 or info.st_uid != 0:
            bad.append(logical)
    return ("fail" if bad else "pass", "; ".join(evidence))


def cron_permissions(ctx):
    paths = ("/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")
    observed, bad = [], []
    for logical in paths:
        try:
            info = ctx.inspector._path(logical).stat()
        except FileNotFoundError:
            continue
        mode = stat.S_IMODE(info.st_mode)
        observed.append(f"{logical}: {mode:04o} uid={info.st_uid}")
        if mode & 0o022 or info.st_uid != 0:
            bad.append(logical)
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(ctx.inspector._path(logical).iterdir()):
                item = logical + "/" + child.name
                meta = ctx.inspector._path(item).stat()
                observed.append(f"{item}: {stat.S_IMODE(meta.st_mode):04o} uid={meta.st_uid}")
                if meta.st_mode & 0o022 or meta.st_uid != 0:
                    bad.append(item)
    if not observed:
        raise Unknown("No se encontraron archivos o directorios cron")
    return ("fail" if bad else "pass", "; ".join(observed))


ACCOUNT_RULES = (
    Rule("sys.accounts.uid_zero", "/etc/passwd", "high", "high", "Hay cuentas adicionales con UID 0",
         "Cambie el UID de cada cuenta distinta de root con usermod -u UID_USUARIO USUARIO, tras revisar sus archivos.",
         "awk -F: '$3 == 0 {print $1}' /etc/passwd"),
    Rule("sys.accounts.empty_passwords", "/etc/shadow", "critical", "high", "Hay cuentas con contraseñas vacías",
         "Bloquee cada cuenta afectada con passwd -l USUARIO y configure una contraseña segura si corresponde.",
         "sudo awk -F: '$2 == \"\" {print $1}' /etc/shadow", CIS, True),
    Rule("sys.accounts.service_shells", "/etc/passwd", "medium", "medium", "Hay cuentas de servicio con shell interactiva",
         "Ejecute usermod -s /usr/sbin/nologin USUARIO para cada cuenta de servicio que no requiera acceso interactivo.",
         "awk -F: '$3 > 0 && $3 < 1000 {print $1, $3, $7}' /etc/passwd"),
    Rule("sys.accounts.sudo_nopasswd", "/etc/sudoers", "high", "medium", "Hay reglas sudo NOPASSWD",
         "Edite con visudo las reglas afectadas y sustituya NOPASSWD: por PASSWD: cuando corresponda.",
         "sudo grep -R -n NOPASSWD /etc/sudoers /etc/sudoers.d", CIS, True),
)


def uid_zero(ctx):
    roots = [row[0] for row in ctx.accounts if int(row[2]) == 0]
    if "root" not in roots:
        raise Unknown("No se encontró la cuenta root con UID 0")
    extra = [name for name in roots if name != "root"]
    return ("fail" if extra else "pass", "UID 0: " + ", ".join(roots))


def empty_passwords(ctx):
    empty = []
    rows = ctx.read("/etc/shadow").splitlines()
    if not rows:
        raise Unknown("/etc/shadow está vacío")
    for row in rows:
        fields = row.split(":")
        if len(fields) < 2 or not fields[0]:
            raise Unknown("Entrada inválida en /etc/shadow")
        if fields[1] == "":
            empty.append(fields[0])
    return ("fail" if empty else "pass", "Cuentas con contraseña vacía: " + (", ".join(empty) if empty else "ninguna"))


def service_shells(ctx):
    try:
        definitions = ctx.read("/etc/login.defs")
    except FileNotFoundError:
        minimum = 1000
    else:
        match = re.search(r"(?m)^\s*UID_MIN\s+(\d+)\s*(?:#.*)?$", definitions)
        if not match:
            raise Unknown("No se pudo determinar UID_MIN en /etc/login.defs")
        minimum = int(match.group(1))
    exceptions = DEFAULT_SERVICE_ACCOUNTS
    if ctx.service_allowlist is not None:
        try:
            with Path(ctx.service_allowlist).open("r", encoding="utf-8") as stream:
                text = stream.read(1024 * 1024 + 1)
            if len(text) > 1024 * 1024:
                raise Unknown("Lista de cuentas de servicio demasiado grande")
            exceptions = set()
            for line in text.splitlines():
                name = line.split("#", 1)[0].strip()
                if name:
                    if not re.fullmatch(r"[a-z_][a-z0-9_.-]*\$?", name):
                        raise Unknown("Cuenta inválida en la lista de excepciones")
                    exceptions.add(name)
        except (OSError, UnicodeError) as exc:
            raise Unknown(f"No se pudo leer la lista de cuentas de servicio: {exc}") from exc
    bad = [row[0] for row in ctx.accounts if 0 < int(row[2]) < minimum and row[0] not in exceptions
           and row[6] not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false",
                              "/bin/sync", "/usr/bin/sync", "/sbin/halt", "/sbin/shutdown", "")]
    return ("fail" if bad else "pass", f"UID 1–{minimum - 1} con shell interactiva: " + (", ".join(bad) if bad else "ninguna")
            + "; excepciones: " + (", ".join(sorted(exceptions)) or "ninguna"))


def sudo_nopasswd(ctx):
    paths = ["/etc/sudoers"]
    directory = ctx.inspector._path("/etc/sudoers.d")
    try:
        paths += ["/etc/sudoers.d/" + p.name for p in sorted(directory.iterdir()) if "." not in p.name and not p.name.endswith("~")]
    except FileNotFoundError:
        pass
    matches = []
    for path in paths:
        for number, raw in enumerate(ctx.read(path).splitlines(), 1):
            stripped = raw.strip()
            include = re.match(r"^(?:#|@)include(dir)?\s+(\S+)", stripped, re.I)
            if include and (not include.group(1) or include.group(2) != "/etc/sudoers.d"):
                raise Unknown("Hay inclusiones sudoers que requieren evaluación adicional")
            if stripped.endswith("\\"):
                raise Unknown("Hay continuaciones sudoers que requieren evaluación adicional")
            if re.search(r"\bNOPASSWD\s*:", raw.split("#", 1)[0], re.I):
                matches.append(f"{path}:{number}")
    return ("fail" if matches else "pass", "Reglas NOPASSWD: " + (", ".join(matches) if matches else "ninguna"))


NETWORK_RULES = (
    Rule("sys.network.exposed_listeners", "ss -tlnp", "low", "high", "Hay puertos TCP escuchando en todas las interfaces",
         "Configure cada servicio indicado para escuchar en 127.0.0.1 o ::1 cuando no requiera acceso remoto.",
         "ss -tln", CIS, False, "standard"),
    Rule("sys.network.firewall", "firewall", "high", "medium", "El firewall no tiene una política de entrada restrictiva",
         "Configure el firewall con política de entrada por defecto DROP o REJECT y habilite únicamente servicios autorizados.",
         "sudo nft list ruleset; sudo ufw status; sudo iptables -S", CIS, True, "standard"),
)


def exposed_listeners(ctx):
    text = ctx.command(["ss", "-tln"])
    if not text.strip():
        raise Unknown("La salida de ss está vacía")
    ports, allowed_processes = set(), set()
    if ctx.listener_allowlist is not None:
        try:
            with Path(ctx.listener_allowlist).open("r", encoding="utf-8") as stream:
                allowlist = stream.read(1024 * 1024 + 1)
            if len(allowlist) > 1024 * 1024:
                raise Unknown("Lista de escuchas demasiado grande")
            for number, raw in enumerate(allowlist.splitlines(), 1):
                entry = raw.split("#", 1)[0].strip()
                if not entry:
                    continue
                key, sep, value = entry.partition(":")
                if sep and key == "port" and value.isdecimal() and 1 <= int(value) <= 65535:
                    ports.add(int(value))
                elif sep and key == "process" and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
                    allowed_processes.add(value.lower())
                else:
                    raise Unknown(f"Entrada inválida en lista de escuchas, línea {number}")
        except (OSError, UnicodeError) as exc:
            raise Unknown(f"No se pudo leer la lista de escuchas: {exc}") from exc

    def parse(output):
        rows = []
        for line in output.splitlines():
            fields = line.split()
            if not fields or fields[0].lower() in ("state", "netid"):
                continue
            if len(fields) < 5:
                raise Unknown("Salida de ss incompleta")
            address = fields[3]
            host, separator, port = address.rpartition(":")
            if not separator or not port.isdigit() or not 1 <= int(port) <= 65535:
                raise Unknown(f"Dirección de escucha no reconocida: {address}")
            host = host.strip("[]")
            if host in ("0.0.0.0", "::", "*"):
                names = {name.lower() for name in re.findall(r'\("([^"\n]+)",pid=', line)}
                rows.append((host, int(port), names))
        return rows

    rows = parse(text)
    extra, missing_processes = {}, set()
    if any(not names for _host, _port, names in rows):
        try:
            for host, port, names in parse(ctx.command(["ss", "-tlnp"])):
                extra.setdefault((host, port), set()).update(names)
                if not names:
                    missing_processes.add((host, port))
        except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired):
            pass  # Process details are optional when permissions or the tool do not allow them.
    exposed, sensitive, inferred = [], False, False
    for host, port, names in rows:
        names = names or extra.get((host, port), set())
        if port in ports or (names and names.issubset(allowed_processes) and (host, port) not in missing_processes):
            continue
        display = f"[{host}]:{port}" if host == "::" else f"{host}:{port}"
        process_text = ", ".join(sorted(names)) if names else "proceso no disponible"
        if names and (host, port) in missing_processes:
            process_text += ", otros procesos no disponibles"
        exposed.append(f"{display} {process_text}")
        by_process = bool(names.intersection(SENSITIVE_PROCESSES))
        by_port = port in SENSITIVE_PORTS or 5900 <= port <= 5999
        sensitive |= by_process or by_port
        inferred |= by_port and not by_process
    if not exposed:
        return "pass", "Escuchas expuestas no exceptuadas: ninguna"
    return ("fail", "Escuchas expuestas:\n" + "\n".join(sorted(set(exposed))),
            "medium" if sensitive and inferred else "high", None, "medium" if sensitive else "low")


def firewall(ctx):
    inactive, uncertainty = [], []
    checked = set()
    if ctx.inspector.runner.which("ufw"):
        try:
            text = ctx.command(["ufw", "status", "verbose"])
        except (Unknown, OSError, subprocess.TimeoutExpired) as exc:
            text = ""
            uncertainty.append(f"ufw: {exc}")
        match = re.search(r"(?im)^status:\s*(active|inactive)\s*$", text)
        if match and match.group(1).lower() == "inactive":
            inactive.append("ufw: inactive")
        elif match:
            policy = re.search(r"(?im)^default:\s*(deny|reject|allow)\s*\(incoming\)", text)
            if policy:
                return ("fail" if policy.group(1).lower() == "allow" else "pass", "ufw activo; entrada: " + policy.group(1).lower())
            uncertainty.append("No se pudo determinar la política de entrada de ufw")
        elif text:
            uncertainty.append("No se pudo interpretar el estado de ufw")
    if ctx.inspector.runner.which("nft"):
        try:
            text = ctx.command(["nft", "list", "ruleset"])
        except (Unknown, OSError, subprocess.TimeoutExpired) as exc:
            text = None
            uncertainty.append(f"nft: {exc}")
        if text is None:
            pass
        elif re.search(r"hook\s+input\b[^\n}]*\bpolicy\s+drop\b", text, re.I):
            return "pass", "nftables: política input drop"
        elif not text.strip():
            checked.add("nft")
            inactive.append("nftables: conjunto de reglas vacío")
        else:
            uncertainty.append("No se pudo demostrar una política nftables de entrada restrictiva")
    if ctx.inspector.runner.which("iptables"):
        try:
            text = ctx.command(["iptables", "-S"])
        except (Unknown, OSError, subprocess.TimeoutExpired) as exc:
            text = None
            uncertainty.append(f"iptables: {exc}")
        if text is None:
            pass
        elif re.search(r"(?m)^-P INPUT (DROP|REJECT)\s*$", text):
            return "pass", "iptables: política INPUT restrictiva"
        elif re.search(r"(?m)^-P INPUT ACCEPT\s*$", text) and not re.search(r"(?m)^-A INPUT\b", text):
            checked.add("iptables")
            inactive.append("iptables: INPUT ACCEPT sin reglas de entrada")
        else:
            uncertainty.append("No se pudo demostrar una política iptables de entrada restrictiva")
    if uncertainty:
        raise Unknown("; ".join(uncertainty))
    if inactive:
        if checked != {"nft", "iptables"}:
            raise Unknown("; ".join(inactive) + "; no se pudieron verificar todos los backends del firewall")
        return "fail", "; ".join(inactive)
    raise Unknown("No se encontró nft, ufw ni iptables")


SYSCTL_TRADEOFFS = {
    "kernel.kptr_restrict": "Puede limitar herramientas de diagnóstico y perfiles del kernel.",
    "kernel.yama.ptrace_scope": "Puede impedir que algunos depuradores se conecten a procesos ajenos.",
    "net.ipv4.conf.all.rp_filter": "El filtrado estricto puede interferir con rutas asimétricas.",
    "fs.suid_dumpable": "El valor 2 puede ser configurado por systemd-coredump para gestionar volcados.",
}
SYSCTL_RULES = tuple(
    Rule("sys.kernel." + key.replace(".", "_"), key, "low" if key in SYSCTL_TRADEOFFS else "medium", "high", f"Valor inseguro de {key}",
         f"Añada '{key} = {expected}' en /etc/sysctl.d/99-cybermirror.conf y aplíquelo con sysctl --system. " + SYSCTL_TRADEOFFS.get(key, ""),
         f"cat /proc/sys/{key.replace('.', '/')}", KERNEL_REF)
    for key, (expected, _mode) in SYSCTL_KEYS.items()
)


def sysctl_value(ctx, key):
    expected, mode = SYSCTL_KEYS[key]
    raw = ctx.read("/proc/sys/" + key.replace(".", "/")).strip()
    try:
        value = int(raw)
    except ValueError:
        return "fail", f"Valor sysctl no numérico para {key}: {raw!r}"
    if value not in SYSCTL_VALUES[key]:
        return "fail", f"Valor sysctl fuera de rango para {key}: {value}"
    passed = value == expected if mode == "eq" else value >= expected
    return ("pass" if passed else "fail", f"{key}={value}; esperado {'>=' if mode == 'min' else '='}{expected}")


MOUNT_RULES = tuple(
    Rule("sys.mount." + name, path, "low", "high", f"Opciones de montaje insuficientes para {path}",
         f"Configure nodev,nosuid,noexec para {path} en /etc/fstab y remonte según su procedimiento.",
         f"findmnt -no TARGET,OPTIONS --target {path}", CIS, False, "standard")
    for name, path in (("tmp", "/tmp"), ("var_tmp", "/var/tmp"), ("dev_shm", "/dev/shm"))
)


def mount_options(ctx, target):
    matches = [(path, kind, options) for path, kind, options in ctx.mounts
               if target == path or target.startswith(path.rstrip("/") + "/") or path == "/"]
    if not matches:
        raise Unknown(f"No se encontró un montaje efectivo para {target}")
    path, _kind, options = max(reversed(matches), key=lambda row: len(row[0]))
    missing = {"nodev", "nosuid", "noexec"} - options
    note = "; solo falta noexec" if missing == {"noexec"} else ""
    if target == "/var/tmp" and path != target:
        note += "; /var/tmp no es un montaje separado"
        remediation = ("Cree un montaje bind para /var/tmp con sudo mount --bind /var/tmp /var/tmp y "
                       "sudo mount -o remount,bind,nodev,nosuid,noexec /var/tmp, o use una partición propia; "
                       "configure la opción persistente en /etc/fstab.")
        return ("fail" if missing else "pass", f"{target}: montaje {path}; opciones {','.join(sorted(options))}; faltan {','.join(sorted(missing)) or 'ninguna'}" + note,
                None, remediation)
    return ("fail" if missing else "pass", f"{target}: montaje {path}; opciones {','.join(sorted(options))}; faltan {','.join(sorted(missing)) or 'ninguna'}" + note)


SERVICE_RULES = (
    Rule("sys.kernel.mac_enforcement", "AppArmor/SELinux", "high", "medium", "No se pudo confirmar una política MAC activa",
         "Habilite AppArmor con systemctl enable --now apparmor o ejecute setenforce 1 y configure SELINUX=enforcing en /etc/selinux/config.",
         "sudo aa-status --json; getenforce", CIS, False, "standard"),
    Rule("sys.kernel.auditd", "auditd", "low", "high", "La auditoría del kernel no está habilitada",
         "Habilite el servicio con systemctl enable --now auditd y configure audit=1 en el arranque.",
         "sudo auditctl -s", CIS, True, "standard"),
    Rule("sys.system.automatic_updates", "APT", "medium", "medium", "Las actualizaciones automáticas APT no están habilitadas",
         "En /etc/apt/apt.conf.d/20auto-upgrades configure APT::Periodic::Update-Package-Lists \"1\"; y APT::Periodic::Unattended-Upgrade \"1\";.",
         "apt-config dump | grep -E 'Update-Package-Lists|Unattended-Upgrade'", CIS, False, "standard"),
)


def mac_enforcement(ctx):
    negative, uncertainty = [], []
    if ctx.inspector.runner.which("aa-status"):
        try:
            data = json.loads(ctx.command(["aa-status", "--json"]))
            profiles = data.get("profiles")
            if not isinstance(profiles, dict):
                raise Unknown("No se pudieron obtener los perfiles AppArmor")
            states = [state.lower() for state in profiles.values() if isinstance(state, str)]
            if len(states) != len(profiles) or any(state not in ("enforce", "complain", "kill", "unconfined") for state in states):
                raise Unknown("No se pudieron interpretar los perfiles AppArmor")
            evidence = (f"AppArmor: enforce={states.count('enforce')}, kill={states.count('kill')}, "
                        f"complain={states.count('complain')}, unconfined={states.count('unconfined')}")
            if any(state in ("enforce", "kill") for state in states):
                return "pass", evidence
            negative.append(evidence)
        except (Unknown, ValueError, AttributeError, OSError, subprocess.TimeoutExpired) as exc:
            uncertainty.append(f"AppArmor: {exc}")
    if ctx.inspector.runner.which("getenforce"):
        try:
            value = ctx.command(["getenforce"]).strip().lower()
            if value not in ("enforcing", "permissive", "disabled"):
                raise Unknown("Estado SELinux no reconocido")
            if value == "enforcing":
                return "pass", "; ".join(negative + uncertainty + ["SELinux: enforcing"])
            negative.append("SELinux: " + value)
        except (Unknown, OSError, subprocess.TimeoutExpired) as exc:
            uncertainty.append(f"SELinux: {exc}")
    if uncertainty:
        raise Unknown("; ".join(uncertainty + negative))
    if negative:
        return "fail", "; ".join(negative)
    raise Unknown("No se pudo verificar AppArmor ni SELinux")


def auditd(ctx):
    if getattr(ctx.inspector.runner, "disabled_reason", None):
        raise Unknown(ctx.inspector.runner.disabled_reason)
    missing = [name for name in ("auditd", "auditctl") if not ctx.inspector.runner.which(name)]
    if missing:
        return "fail", ", ".join(missing) + " no está instalado o no se encuentra en las rutas del sistema"
    text = ctx.command(["auditctl", "-s"])
    match = re.search(r"(?m)^enabled\s+([012])\s*$", text)
    if not match:
        raise Unknown("Estado de auditoría no reconocido")
    enabled = match.group(1)
    if enabled == "0":
        return "fail", "audit enabled=0"
    pid = re.search(r"(?m)^pid\s+(\d+)\s*$", text)
    if not pid:
        raise Unknown("No se pudo determinar el proceso auditd")
    return ("pass" if int(pid.group(1)) > 0 else "fail", f"audit enabled={enabled}; pid={pid.group(1)}")


def automatic_updates(ctx):
    if getattr(ctx.inspector.runner, "disabled_reason", None):
        raise Unknown(ctx.inspector.runner.disabled_reason)
    if not ctx.inspector.runner.which("unattended-upgrade"):
        return "fail", "unattended-upgrade no está instalado o no se encuentra en las rutas del sistema"
    text = ctx.command(["apt-config", "dump"])
    values = {}
    for line in text.splitlines():
        line = line.split("//", 1)[0].strip()
        match = re.fullmatch(r'APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)\s+"?(\d+)"?\s*;', line, re.I)
        if match:
            values[match.group(1).lower()] = int(match.group(2))
        elif re.match(r'APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)\b', line, re.I):
            raise Unknown("Valor APT de actualización automática no interpretable")
    missing = {"update-package-lists", "unattended-upgrade"} - set(values)
    if missing:
        return "fail", "Faltan ajustes APT de actualización automática: " + ", ".join(sorted(missing))
    return ("pass" if all(value > 0 for value in values.values()) else "fail", f"Configuración APT: {values}")


WALK_RULES = (
    Rule("sys.files.unexpected_suid_sgid", "suid/sgid", "high", "medium", "Hay archivos SUID/SGID fuera de la lista base",
         "Revise cada archivo indicado; si no requiere privilegios, ejecute chmod u-s,g-s RUTA.",
         "find /usr /opt /etc -xdev -type f -perm /6000 -print", CIS, False, "standard"),
    Rule("sys.files.world_writable_directories", "world-writable", "high", "high", "Hay directorios escribibles por todos sin sticky bit",
         "Para cada directorio compartido indicado ejecute chmod +t RUTA; si no debe ser público, ejecute chmod o-w RUTA.",
         "find /usr /opt /etc -xdev -type d -perm -0002 ! -perm -1000 -print", CIS, False, "standard"),
)


def walk_result(ctx, index):
    suid, directories, count, incomplete = ctx.walk
    affected = (suid, directories)[index]
    status = "fail" if affected else ("unknown" if incomplete else "pass")
    evidence = f"Entradas revisadas: {count}; rutas: " + (", ".join(affected) if affected else "ninguna")
    if incomplete:
        evidence += "; recorrido incompleto: " + "; ".join(incomplete)
    return status, evidence


def all_rules(profile):
    rules = [*SSH_RULES, *FILE_RULES, *ACCOUNT_RULES, *NETWORK_RULES, *SYSCTL_RULES, *MOUNT_RULES, *SERVICE_RULES, *WALK_RULES]
    levels = {"basic": 0, "standard": 1, "deep": 2}
    return [rule for rule in rules if levels[rule.profile] <= levels[profile]]


def run_checks(inspector, target, profile, privileged, suid_allowlist=None, max_entries=250000, max_seconds=15.0,
               service_allowlist=None, exclude_paths=(), listener_allowlist=None):
    ctx = Context(inspector, privileged, suid_allowlist, max_entries, max_seconds, service_allowlist, exclude_paths, listener_allowlist)
    results = ssh_results(ctx, target)
    results.extend(evaluate(rule, target, ctx, fn) for rule, fn in zip(FILE_RULES[:2], (lambda: ssh_directory(ctx), lambda: ssh_keys(ctx))))
    results.extend(evaluate(rule, target, ctx, fn) for rule, fn in zip(ACCOUNT_RULES,
                   (lambda: uid_zero(ctx), lambda: empty_passwords(ctx), lambda: service_shells(ctx), lambda: sudo_nopasswd(ctx))))
    results.extend(evaluate(rule, target, ctx, lambda key=key: sysctl_value(ctx, key)) for rule, key in zip(SYSCTL_RULES, SYSCTL_KEYS))
    if profile in ("standard", "deep"):
        results.append(evaluate(FILE_RULES[2], target, ctx, lambda: cron_permissions(ctx)))
        results.extend(evaluate(rule, target, ctx, fn) for rule, fn in zip(NETWORK_RULES, (lambda: exposed_listeners(ctx), lambda: firewall(ctx))))
        results.extend(evaluate(rule, target, ctx, lambda path=rule.subject: mount_options(ctx, path)) for rule in MOUNT_RULES)
        results.extend(evaluate(rule, target, ctx, fn) for rule, fn in zip(SERVICE_RULES,
                       (lambda: mac_enforcement(ctx), lambda: auditd(ctx), lambda: automatic_updates(ctx))))
    if profile in ("standard", "deep"):
        results.extend(evaluate(rule, target, ctx, lambda index=index: walk_result(ctx, index)) for index, rule in enumerate(WALK_RULES))
    return results
