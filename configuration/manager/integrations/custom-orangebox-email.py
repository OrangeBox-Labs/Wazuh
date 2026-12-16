#!/usr/bin/env python3

import sys
import json
import os
import time
import fcntl
import html
import textwrap
import hashlib
import subprocess

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from orangebox_active_response import (
    firewall_drop_policy_for_alert,
    should_render_firewall_drop_status,
)

import re
import shlex


# ============================================================================
# EXCEPCIONES DE CORREO / SUPRESIONES OPERACIONALES (FAIL-OPEN)
# ============================================================================
#
# Este segmento contiene filtros de notificacion deliberadamente ubicados en
# la integracion de correo, no en las reglas de deteccion. Las excepciones
# solo evitan el email: nunca borran ni rebajan la alerta original de Wazuh.
#
# Motivo: las excepciones equivalentes probadas en reglas Wazuh no se
# comportaron de forma fiable en estos casos (las alertas siguieron llegando
# y provocaron tormentas de correo). La integracion recibe el JSON ya
# generado y puede validar conjuntamente agente, regla, ruta, evento y
# atribucion Who-Data antes de decidir si entrega el mensaje. Si falta un dato
# o no coincide exactamente, opera fail-open y deja pasar el correo.
#
# Mantener cada excepcion acotada y documentada. No crear exclusiones globales
# por proceso, ruta o regla completa. Los filtros Google globales se limitan
# a combinaciones exactas de regla, ruta, modo y evidencia FIM verificable:
# 10036 para /etc/hosts y 10032 para /etc/sudoers.d/google_sudoers.
# ============================================================================

def _is_expected_google_hosts_rewrite(alert_json):
    """Reconoce churn de entradas /etc/hosts administradas por Google Cloud.

    Solo controla correo para la regla 10036 y la ruta exacta /etc/hosts.
    Acepta reescrituras semanticas de entradas MDS/Hostname, entradas
    dinamicas Google Hostname agregadas o retiradas en una sola linea y la
    variante historica Who-Data sin diff.

    Para una unica alta/baja de una entrada Google Hostname no fija IP,
    FQDN, alias, hostname, agent.ip, hashes ni longitudes de tokens. En
    Who-Data exige usuario efectivo root, sin fijar proceso, padre, PID/PPID
    ni cwd. En scheduled/realtime admite eventos sin auditoria.

    Cualquier cambio adicional en el mismo diff, archivo distinto, marcador
    que no sea Google Hostname, usuario no root en Who-Data o evento que no
    sea modified opera fail-open. La alerta original permanece en Wazuh;
    esta funcion solo controla el correo.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    if not isinstance(rule, dict) or str(rule.get("id", "")) != "10036":
        return False

    syscheck = alert_json.get("syscheck", {})
    if not isinstance(syscheck, dict) or syscheck.get("path") != "/etc/hosts":
        return False

    event = str(syscheck.get("event", "")).strip().lower()
    if event and event != "modified":
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if mode not in ("whodata", "scheduled", "realtime"):
        return False
    diff = syscheck.get("diff")

    # Algunos eventos Whodata de esta reescritura llegan sin diff, aunque
    # Wazuh sí entrega la identidad del proceso y su padre. Aceptamos solo
    # la cadena exacta observada: root (UID 0) -> /usr/bin/bash -> /usr/bin/sed,
    # ejecutada desde / y con UID efectivo 0.
    if not isinstance(diff, str) or not diff.strip():
        if mode != "whodata":
            return False

        audit = syscheck.get("audit", {})
        if not isinstance(audit, dict):
            return False

        user = audit.get("user", {})
        process = audit.get("process", {})
        effective_user = audit.get("effective_user", {})
        if not all(isinstance(item, dict) for item in (user, process, effective_user)):
            return False

        # En algunos eventos Whodata el agente entrega el PPID, pero no
        # resuelve parent_name y el correo lo presenta como N/A. Aceptamos
        # ese caso solo con PID/PPID numericos; si el nombre esta disponible,
        # debe ser bash. Un padre identificado distinto sigue siendo fail-open.
        parent_name = str(process.get("parent_name") or "").strip()
        parent_pid = process.get("ppid")
        process_pid = process.get("id")
        parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0
        process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
        parent_matches = (
            parent_name == "/usr/bin/bash"
            or (
                parent_name.upper() in ("", "N/A", "UNKNOWN")
                and parent_pid_valid
            )
        )

        return (
            user.get("name") == "root"
            and str(user.get("id", "")) == "0"
            and str(effective_user.get("id", "")) == "0"
            and process.get("name") == "/usr/bin/sed"
            and process_pid_valid
            and parent_pid_valid
            and parent_matches
            and process.get("cwd") == "/"
        )

    diff = diff.rstrip("\r\n")

    # Google Cloud puede agregar o retirar por separado la entrada dinamica
    # Hostname de /etc/hosts. El marker identifica el artefacto administrado;
    # no fijamos IP, FQDN, alias, hostname, hashes ni longitud del nombre.
    # Es una sola linea: cualquier cambio adicional vuelve a fail-open.
    single_entry_change = re.fullmatch(
        r"(?:\d+(?:,\d+)?d\d+(?:,\d+)?\n<[ \t]*(?P<deleted>[^\r\n]+)"
        r"|\d+a\d*\n>[ \t]*(?P<added>[^\r\n]+))",
        diff,
    )
    if single_entry_change:
        entry_line = (
            single_entry_change.group("deleted")
            if single_entry_change.group("deleted") is not None
            else single_entry_change.group("added")
        ).strip()
        ipv4 = (
            r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
            r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
        )
        google_hostname_entry = re.fullmatch(
            r"(?P<ip>" + ipv4 + r")[ \t]+"
            r"(?P<hostname>[A-Za-z0-9][A-Za-z0-9.-]*)[ \t]+"
            r"(?P<aliases>[A-Za-z0-9][A-Za-z0-9._-]*"
            r"(?:[ \t]+[A-Za-z0-9][A-Za-z0-9._-]*)*)"
            r"[ \t]+#[ \t]*Added[ \t]+by[ \t]+Google"
            r"[ \t]*-[ \t]*Hostname\b",
            entry_line,
            flags=re.IGNORECASE,
        )
        if not google_hostname_entry:
            return False

        # Who-Data: exigir identidad root, pero no una ruta concreta de sed,
        # bash, PID/PPID ni cwd. Scheduled/realtime no siempre aportan audit.
        if mode == "whodata":
            audit = syscheck.get("audit", {})
            if not isinstance(audit, dict):
                return False
            user = audit.get("user", {})
            effective_user = audit.get("effective_user", {})
            if not isinstance(user, dict) or not isinstance(effective_user, dict):
                return False
            if (
                str(user.get("id", "")) != "0"
                or str(effective_user.get("id", "")) != "0"
                or str(user.get("name", "")).lower() != "root"
                or str(effective_user.get("name", "")).lower() != "root"
            ):
                return False
        elif syscheck.get("audit"):
            # No mezclar un evento programado/realtime con una auditoria parcial.
            return False

        return True

    # Reescrituras de entradas que conservan su identidad semantica.
    # Este caso historico acepta el formato d + a con la misma entrada.
    deletion_match = re.fullmatch(
        r"(?P<old_line>\d+)d(?P<new_line>\d+)\n"
        r"<[ \t]*(?P<old>[^\r\n]+)",
        diff,
    )
    if deletion_match:
        if mode != "whodata":
            return False

        old_line = deletion_match.group("old").strip()
        hostname_entry = re.fullmatch(
            r"(?P<ip>(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
            r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})"
            r"[ \t]+(?P<hostname>[A-Za-z0-9][A-Za-z0-9.-]*)"
            r"[ \t]+(?P<alias>[A-Za-z0-9][A-Za-z0-9._-]*)"
            r"[ \t]+# Added by Google - Hostname",
            old_line,
        )
        if not hostname_entry:
            return False

        agent = alert_json.get("agent", {})
        if (
            not isinstance(agent, dict)
            or str(agent.get("ip", "")).strip() != hostname_entry.group("ip")
        ):
            return False

        audit = syscheck.get("audit", {})
        if not isinstance(audit, dict):
            return False

        user = audit.get("user", {})
        process = audit.get("process", {})
        effective_user = audit.get("effective_user", {})
        if not all(isinstance(item, dict) for item in (user, process, effective_user)):
            return False

        process_pid = process.get("id")
        parent_pid = process.get("ppid")
        process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
        parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

        parent_name = str(process.get("parent_name") or "").strip()
        parent_matches = (
            parent_name == "/usr/bin/bash"
            or (parent_name.upper() in ("", "N/A", "UNKNOWN") and parent_pid_valid)
        )

        return (
            user.get("name") == "root"
            and str(user.get("id", "")) == "0"
            and effective_user.get("name") == "root"
            and str(effective_user.get("id", "")) == "0"
            and process.get("name") == "/usr/bin/sed"
            and process_pid_valid
            and parent_pid_valid
            and parent_matches
            and process.get("cwd") == "/"
        )

    match = re.fullmatch(
        r"(?:\d+(?:,\d+)?d\d+(?:,\d+)?)\n"
        r"<[ \t]*(?P<old>[^\r\n]+)\n"
        r"\d+(?:,\d+)?a(?:\d+(?:,\d+)?)?\n"
        r">[ \t]*(?P<new>[^\r\n]+)",
        diff,
    )
    if not match:
        return False

    def google_line_identity(line):
        line = line.strip()
        if re.fullmatch(
            r"169\.254\.169\.254[ \t]+metadata\.google\.internal"
            r"[ \t]+# Added by Google(?: - MDS)?",
            line,
        ):
            return ("mds", "169.254.169.254", "metadata.google.internal")

        hostname = re.fullmatch(
            r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})[ \t]+"
            r"(?P<hostname>[A-Za-z0-9][A-Za-z0-9.-]*)[ \t]+"
            r"(?P<alias>[A-Za-z0-9][A-Za-z0-9._-]*)[ \t]+"
            r"# Added by Google(?: - Hostname)?",
            line,
        )
        if hostname:
            return (
                "hostname",
                hostname.group("ip"),
                hostname.group("hostname"),
                hostname.group("alias"),
            )
        return None

    old_identity = google_line_identity(match.group("old"))
    new_identity = google_line_identity(match.group("new"))
    if old_identity is None or old_identity != new_identity:
        return False

    # La entrada fija de Google MDS puede ser reordenada por dos cadenas
    # automatizadas observadas: zabbix_agent2 (UID/EUID 981, systemd como
    # padre directo) o root -> bash -> sed (UID/EUID 0, PID/PPID validos).
    # En ambos casos el diff debe ser el reemplazo exacto de la misma entrada
    # MDS; no se acepta por nombre de agente solamente.
    if old_identity == ("mds", "169.254.169.254", "metadata.google.internal"):
        if mode == "whodata":
            audit = syscheck.get("audit", {})
            if not isinstance(audit, dict):
                return False
            user = audit.get("user", {})
            process = audit.get("process", {})
            effective_user = audit.get("effective_user", {})
            if not all(isinstance(item, dict) for item in (user, process, effective_user)):
                return False

            process_pid = process.get("id")
            parent_pid = process.get("ppid")
            process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
            parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

            zabbix_mds_rewrite = (
                user.get("name") == "zabbix"
                and str(user.get("id", "")) == "981"
                and effective_user.get("name") == "zabbix"
                and str(effective_user.get("id", "")) == "981"
                and process.get("name") == "/usr/sbin/zabbix_agent2"
                and process_pid_valid
                and str(parent_pid or "") == "1"
                and process.get("parent_name") == "/usr/lib/systemd/systemd"
                and process.get("cwd") == "/"
            )

            # Wazuh puede conservar el PPID pero no resolver el nombre
            # del padre; el correo lo muestra como N/A (PPID numerico).
            # Si el nombre esta disponible, debe ser bash. Un padre conocido
            # y distinto, o un PPID ausente/invalido, sigue siendo fail-open.
            parent_name = str(process.get("parent_name") or "").strip()
            root_parent_matches = (
                parent_name == "/usr/bin/bash"
                or (
                    parent_name.upper() in ("", "N/A", "UNKNOWN")
                    and parent_pid_valid
                )
            )

            root_sed_rewrite = (
                user.get("name") == "root"
                and str(user.get("id", "")) == "0"
                and effective_user.get("name") == "root"
                and str(effective_user.get("id", "")) == "0"
                and process.get("name") == "/usr/bin/sed"
                and process_pid_valid
                and parent_pid_valid
                and root_parent_matches
                and process.get("cwd") == "/"
            )

            return zabbix_mds_rewrite or root_sed_rewrite
        if mode in ("scheduled", "realtime"):
            return True
        return False

    if mode in ("scheduled", "realtime"):
        return True
    if mode != "whodata":
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(isinstance(item, dict) for item in (user, process, effective_user)):
        return False
    if user.get("name") != "root" or str(effective_user.get("id", "")) != "0":
        return False

    process_name = str(process.get("name", ""))
    return (
        process_name == "/usr/bin/sed"
        or process_name in (
            "/var/ossec/bin/wazuh-syscheckd",
            "/opt/ossec/bin/wazuh-syscheckd",
        )
    )




def _is_expected_google_hosts_whitespace_normalization(alert_json):
    """Reconoce la normalizacion de espacios de las entradas administradas por Google Cloud.

    El FIM puede entregar ambas entradas Google (MDS y Hostname) en un unico
    diff. No se compara el texto literal ni los hashes: se comparan las
    identidades semanticas de las entradas antes/despues. La excepcion se
    mantiene limitada a /etc/hosts, regla 10036 y una escritura root/sed
    cuando el modo es Who-Data.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if (
        str(rule.get("id", "")) != "10036"
        or syscheck.get("path") != "/etc/hosts"
        or str(syscheck.get("event", "")).lower() != "modified"
        or mode not in ("whodata", "scheduled", "realtime")
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff.strip():
        return False

    lines = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")
    if not lines or re.fullmatch(r"\d+(?:,\d+)?c\d+(?:,\d+)?", lines[0]) is None:
        return False
    if lines.count("---") != 1:
        return False

    separator = lines.index("---")
    old_lines = lines[1:separator]
    new_lines = lines[separator + 1:]
    if not old_lines or not new_lines or len(old_lines) != len(new_lines):
        return False
    if any(not line.startswith("<") for line in old_lines):
        return False
    if any(not line.startswith(">") for line in new_lines):
        return False

    ipv4 = (
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    )

    def google_entry_identity(raw_line):
        entry = raw_line[1:].strip()
        if re.fullmatch(
            r"169\.254\.169\.254[ \t]+metadata\.google\.internal"
            r"[ \t]+# Added by Google(?:[ \t]*-[ \t]*MDS)?",
            entry,
            flags=re.IGNORECASE,
        ):
            return ("mds", "169.254.169.254", "metadata.google.internal")

        hostname = re.fullmatch(
            r"(?P<ip>" + ipv4 + r")[ \t]+"
            r"(?P<hostname>[A-Za-z0-9][A-Za-z0-9.-]*)[ \t]+"
            r"(?P<alias>[A-Za-z0-9][A-Za-z0-9._-]*)[ \t]+"
            r"# Added by Google(?:[ \t]*-[ \t]*Hostname)?",
            entry,
            flags=re.IGNORECASE,
        )
        if hostname:
            return (
                "hostname",
                hostname.group("ip"),
                hostname.group("hostname").lower(),
                hostname.group("alias").lower(),
            )
        return None

    old_entries = [google_entry_identity(line) for line in old_lines]
    new_entries = [google_entry_identity(line) for line in new_lines]
    if (
        any(entry is None for entry in old_entries)
        or any(entry is None for entry in new_entries)
        or sorted(old_entries) != sorted(new_entries)
    ):
        return False

    # Si se modifica la entrada de hostname, debe seguir correspondiendo
    # a la IP informada por el agente. La entrada MDS es fija.
    agent_ip = str(agent.get("ip", "")).strip()
    hostname_entries = [entry for entry in old_entries if entry[0] == "hostname"]
    if hostname_entries and any(entry[1] != agent_ip for entry in hostname_entries):
        return False

    if mode in ("scheduled", "realtime"):
        return not syscheck.get("audit")

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/sed"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and process.get("cwd") == "/"
    )


def _is_expected_google_hosts_metadata_reorder(alert_json):
    """Reconoce el intercambio exacto de las dos entradas Google de /etc/hosts.

    Acepta:
      - scheduled/realtime sin auditoría; y
      - whodata únicamente cuando la escritura la reporta el wazuh-syscheckd
        del propio agente, ejecutado como root y bajo systemd.

    En todos los casos las dos identidades semánticas deben ser idénticas,
    solo puede cambiar su orden, y la IP de Hostname debe coincidir con
    agent.ip. La excepción controla exclusivamente el correo.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if (
        str(rule.get("id", "")) != "10036"
        or syscheck.get("path") != "/etc/hosts"
        or str(syscheck.get("event", "")).lower() != "modified"
        or mode not in ("scheduled", "realtime", "whodata")
    ):
        return False

    if mode in ("scheduled", "realtime"):
        if syscheck.get("audit"):
            return False
    else:
        audit = syscheck.get("audit", {})
        if not isinstance(audit, dict):
            return False
        user = audit.get("user", {})
        effective_user = audit.get("effective_user", {})
        process = audit.get("process", {})
        if not all(isinstance(item, dict) for item in (user, effective_user, process)):
            return False

        process_name = str(process.get("name", ""))
        process_roots = {
            "/opt/ossec/bin/wazuh-syscheckd": "/opt/ossec",
            "/var/ossec/bin/wazuh-syscheckd": "/var/ossec",
        }
        process_pid = process.get("id")
        parent_pid = process.get("ppid")
        process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
        parent_name = str(process.get("parent_name", ""))

        if not (
            user.get("name") == "root"
            and str(user.get("id", "")) == "0"
            and effective_user.get("name") == "root"
            and str(effective_user.get("id", "")) == "0"
            and process_name in process_roots
            and process_pid_valid
            and str(parent_pid or "") == "1"
            and parent_name in ("/usr/lib/systemd/systemd", "/lib/systemd/systemd")
            and process.get("cwd") == process_roots.get(process_name)
        ):
            return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    lines = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")
    if (
        len(lines) != 6
        or re.fullmatch(r"\d+,\d+c\d+,\d+", lines[0]) is None
        or lines[3] != "---"
        or not lines[1].startswith("<")
        or not lines[2].startswith("<")
        or not lines[4].startswith(">")
        or not lines[5].startswith(">")
    ):
        return False

    hostname_pattern = re.compile(
        r"(?P<ip>(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})"
        r"[ \t]+(?P<hostname>[A-Za-z0-9][A-Za-z0-9.-]*)"
        r"[ \t]+(?P<alias>[A-Za-z0-9][A-Za-z0-9._-]*)"
        r"[ \t]+# Added by Google - Hostname"
    )
    mds_pattern = re.compile(
        r"169\.254\.169\.254[ \t]+metadata\.google\.internal"
        r"[ \t]+# Added by Google - MDS"
    )

    old_hostname = hostname_pattern.fullmatch(lines[1][1:].strip())
    old_mds = mds_pattern.fullmatch(lines[2][1:].strip())
    new_mds = mds_pattern.fullmatch(lines[4][1:].strip())
    new_hostname = hostname_pattern.fullmatch(lines[5][1:].strip())
    if not all((old_hostname, old_mds, new_mds, new_hostname)):
        return False

    # Ambas entradas deben ser las mismas, únicamente intercambiadas.
    return (
        old_hostname.group("ip") == str(agent.get("ip", "")).strip()
        and old_hostname.group("ip") == new_hostname.group("ip")
        and old_hostname.group("hostname") == new_hostname.group("hostname")
        and old_hostname.group("alias") == new_hostname.group("alias")
    )


def _is_google_hosts_semantic_noop(alert_json):
    """Suprime ruido FIM cuando /etc/hosts solo reserializa entradas Google sin cambiar su significado.

    No depende de la letra del comando diff, los números de línea, el orden,
    espacios, mayúsculas del hostname ni del sufijo opcional del comentario.
    Soporta diff normal y unified diff. Todos los renglones modificados deben
    ser entradas Google administradas y el conjunto semántico anterior debe
    ser idéntico al nuevo. Una sola entrada extraña, una IP/FQDN/alias distinto,
    una adición/eliminación real o un diff incompleto opera fail-open.

    La excepción controla exclusivamente el correo. La alerta y sus hashes
    permanecen intactos en Wazuh.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if (
        str(rule.get("id", "")) != "10036"
        or syscheck.get("path") != "/etc/hosts"
        or str(syscheck.get("event", "")).lower() != "modified"
        or mode not in ("whodata", "scheduled", "realtime")
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff.strip():
        return False

    ipv4 = (
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    )

    def entry_identity(raw):
        entry = raw.strip()
        if "#" not in entry:
            return None

        mapping, comment = entry.split("#", 1)
        if re.match(
            r"^[ \t]*Added[ \t]+by[ \t]+Google\b",
            comment,
            flags=re.IGNORECASE,
        ) is None:
            return None

        tokens = mapping.split()
        if tokens == ["169.254.169.254", "metadata.google.internal"]:
            return ("mds", "169.254.169.254", "metadata.google.internal")

        if len(tokens) < 2 or re.fullmatch(ipv4, tokens[0]) is None:
            return None
        host = tokens[1]
        aliases = tokens[2:]
        if (
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host) is None
            or any(
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", alias) is None
                for alias in aliases
            )
        ):
            return None

        return (
            "hostname",
            tokens[0],
            host.rstrip(".").lower(),
            tuple(sorted(alias.lower() for alias in aliases)),
        )

    def semantic_sets_match(old_lines, new_lines):
        if not old_lines or not new_lines:
            return False
        old_entries = [entry_identity(line) for line in old_lines]
        new_entries = [entry_identity(line) for line in new_lines]
        if any(entry is None for entry in old_entries + new_entries):
            return False
        if sorted(old_entries) != sorted(new_entries):
            return False

        # Si aparece una entrada Hostname, su IP debe corresponder al agente.
        agent_ip = str(agent.get("ip", "")).strip()
        for entry in old_entries + new_entries:
            if entry[0] == "hostname" and (not agent_ip or entry[1] != agent_ip):
                return False
        return True

    normalized = diff.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    lines = normalized.split("\n")

    # Unified diff: permite cabeceras Git y múltiples hunks. Se comparan todos
    # los renglones +/-; los renglones de contexto no participan.
    if any(line.startswith("@@ ") for line in lines):
        old_lines = []
        new_lines = []
        in_hunk = False
        saw_hunk = False
        for line in lines:
            if line.startswith("@@ "):
                in_hunk = True
                saw_hunk = True
                continue
            if not in_hunk:
                if (
                    line.startswith("diff ")
                    or line.startswith("index ")
                    or line.startswith("--- ")
                    or line.startswith("+++ ")
                    or not line.strip()
                ):
                    continue
                return False
            if line.startswith("-"):
                old_lines.append(line[1:].strip())
            elif line.startswith("+"):
                new_lines.append(line[1:].strip())
            elif line.startswith(" ") or line == r"\ No newline at end of file":
                continue
            else:
                return False
        return saw_hunk and semantic_sets_match(old_lines, new_lines)

    # Normal diff: admite cualquier combinación de a/c/d, rangos de varias
    # líneas y múltiples bloques, sin depender de posiciones concretas.
    command_re = re.compile(
        r"^(?P<old_start>[0-9]+)(?:,(?P<old_end>[0-9]+))?"
        r"(?P<op>[acd])"
        r"(?P<new_start>[0-9]+)(?:,(?P<new_end>[0-9]+))?$"
    )
    old_lines = []
    new_lines = []
    index = 0
    commands = 0

    def consume_prefixed(prefix, count, target, start):
        for offset in range(count):
            position = start + offset
            if position >= len(lines) or not lines[position].startswith(prefix):
                return None
            target.append(lines[position][1:].strip())
        return start + count

    while index < len(lines):
        match = command_re.fullmatch(lines[index].strip())
        if not match:
            return False
        commands += 1
        op = match.group("op")
        old_start = int(match.group("old_start"))
        old_end = int(match.group("old_end") or old_start)
        new_start = int(match.group("new_start"))
        new_end = int(match.group("new_end") or new_start)
        if old_end < old_start or new_end < new_start:
            return False
        if op in ("d", "c") and old_start == 0:
            return False
        old_count = old_end - old_start + 1
        new_count = new_end - new_start + 1

        index += 1
        if op in ("d", "c"):
            index = consume_prefixed("<", old_count, old_lines, index)
            if index is None:
                return False

        if op == "c":
            if index >= len(lines) or lines[index].strip() != "---":
                return False
            index += 1

        if op in ("a", "c"):
            index = consume_prefixed(">", new_count, new_lines, index)
            if index is None:
                return False

    return commands > 0 and semantic_sets_match(old_lines, new_lines)


def _is_expected_google_hosts_atomic_rewrite_without_diff(alert_json):
    """Reconoce reescrituras atomicas de /etc/hosts sin diff utilizable.

    Es global: no fija hostname, IP, grupo, tamaño absoluto ni pares de hashes
    aprendidos de servidores concretos. Solo acepta regla 10036, /etc/hosts,
    evento modified en modo scheduled/realtime, diff ausente/placeholder y
    cambios FIM limitados a inode, mtime y hashes. Exige inode + mtime + SHA256,
    hashes anterior/nuevo validos y distintos, y ausencia de cambio de tamaño.

    Como no existe diff de contenido, esta excepcion no puede demostrar que
    el nuevo mapeo sea benigno. Es una politica operacional para reescrituras
    atomicas del archivo y solo suprime el email; la alerta permanece en Wazuh.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if not isinstance(rule, dict) or not isinstance(syscheck, dict):
        return False

    if (
        str(rule.get("id", "")) != "10036"
        or syscheck.get("path") != "/etc/hosts"
        or str(syscheck.get("event", "")).strip().lower() != "modified"
        or str(syscheck.get("mode", "")).strip().lower() not in ("scheduled", "realtime")
    ):
        return False

    # Solo se acepta la ausencia real de diff o el placeholder del formatter.
    diff = syscheck.get("diff")
    if isinstance(diff, str) and diff.strip() and diff.strip().lower() not in (
        "no content changes were found for this file.",
        "no content changes were found for this file",
    ):
        return False

    # Un scheduled/realtime sin auditoria es el escenario esperado. Si aparece
    # una auditoria parcial, no reinterpretar el evento como reescritura ciega.
    if syscheck.get("audit"):
        return False

    changed = syscheck.get("changed_attributes")
    if isinstance(changed, str):
        changed_attributes = {
            item.strip().lower()
            for item in re.split(r"[,;]", changed)
            if item.strip()
        }
    elif isinstance(changed, list):
        changed_attributes = {
            str(item).strip().lower()
            for item in changed
            if str(item).strip()
        }
    else:
        return False

    allowed_attributes = {"inode", "mtime", "md5", "sha1", "sha256"}
    if (
        not changed_attributes
        or not changed_attributes.issubset(allowed_attributes)
        or not {"inode", "mtime", "sha256"}.issubset(changed_attributes)
        or "size" in changed_attributes
    ):
        return False

    # Cuando los tamaños anterior/nuevo están disponibles, deben coincidir.
    # Si Wazuh no entrega ambos, la ausencia de "size" en changed_attributes
    # es el único indicador de que el tamaño no cambió.
    size_before = syscheck.get("size_before")
    size_after = syscheck.get("size_after")
    if size_before not in (None, "") and size_after not in (None, ""):
        if str(size_before).strip() != str(size_after).strip():
            return False

    full_log = alert_json.get("full_log", "")
    if not isinstance(full_log, str):
        full_log = ""

    hash_lengths = {"md5": 32, "sha1": 40, "sha256": 64}
    for algorithm in ("md5", "sha1", "sha256"):
        if algorithm not in changed_attributes:
            continue

        length = hash_lengths[algorithm]
        before = str(syscheck.get(f"{algorithm}_before", "")).strip().lower()
        after = str(syscheck.get(f"{algorithm}_after", "")).strip().lower()

        # Fallback al log crudo: Wazuh puede registrar las dos huellas allí
        # aunque no las exponga como campos individuales de syscheck.
        if not before:
            match_before = re.search(
                rf"""Old {algorithm}sum was:\s*['"]?(?P<hash>[0-9a-fA-F]{{{length}}})""",
                full_log,
                flags=re.IGNORECASE,
            )
            if match_before:
                before = match_before.group("hash").lower()
        if not after:
            match_after = re.search(
                rf"""New {algorithm}sum is\s*:\s*['"]?(?P<hash>[0-9a-fA-F]{{{length}}})""",
                full_log,
                flags=re.IGNORECASE,
            )
            if match_after:
                after = match_after.group("hash").lower()

        if (
            re.fullmatch(rf"[0-9a-f]{{{length}}}", before) is None
            or re.fullmatch(rf"[0-9a-f]{{{length}}}", after) is None
            or before == after
        ):
            return False

    return True

def _is_expected_google_sudoers_recreation(alert_json):
    """Reconoce los dos estados FIM observados al recrear google_sudoers.

    La excepcion es global, pero queda limitada a la regla de modificacion
    10032, la ruta exacta, realtime y las huellas completas del archivo vacio
    o de la politica canonica de Google. Si Wazuh entrega el estado previo,
    tambien debe coincidir con el sentido de la transicion esperado.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if not isinstance(rule, dict) or not isinstance(syscheck, dict):
        return False

    if (
        str(rule.get("id", "")) != "10032"
        or syscheck.get("path") != "/etc/sudoers.d/google_sudoers"
        or str(syscheck.get("mode", "")).strip().lower() != "realtime"
    ):
        return False

    event = str(syscheck.get("event", "")).strip().lower()
    if event and event != "modified":
        return False

    changed_attributes = syscheck.get("changed_attributes")
    if isinstance(changed_attributes, list):
        allowed_attributes = {"inode", "mtime", "size", "md5", "sha1", "sha256"}
        if not {
            str(attribute).strip().lower()
            for attribute in changed_attributes
        }.issubset(allowed_attributes):
            return False

    empty_state = {
        "size": "0",
        "md5": "d41d8cd98f00b204e9800998ecf8427e",
        "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
    canonical_state = {
        "size": "43",
        "md5": "ed92b51e38a54f8fb1d5ad30331c6eeb",
        "sha1": "77bffd38f306c1750592f1983579b3ca5081f9b3",
        "sha256": "24a370c5da8aabca71ecee3a1abc691429e618dfc667bef59aeee2a202c04b6c",
    }

    size_after = str(syscheck.get("size_after", "")).strip()
    if size_after == empty_state["size"]:
        expected_after, expected_before = empty_state, canonical_state
    elif size_after == canonical_state["size"]:
        expected_after, expected_before = canonical_state, empty_state
    else:
        return False

    for attribute in ("md5", "sha1", "sha256"):
        observed = str(syscheck.get(f"{attribute}_after", "")).strip().lower()
        if observed != expected_after[attribute]:
            return False

    # Wazuh versions/payloads can omit the previous-state fields. When present,
    # do not ignore them: they must describe the inverse known state.
    size_before = syscheck.get("size_before")
    if size_before not in (None, ""):
        if str(size_before).strip() != expected_before["size"]:
            return False

    for attribute in ("md5", "sha1", "sha256"):
        previous = syscheck.get(f"{attribute}_before")
        if previous not in (None, ""):
            if str(previous).strip().lower() != expected_before[attribute]:
                return False

    return True


def _is_expected_google_hosts_hostname_addition(alert_json):
    """Reconoce la inserción Who-Data de la entrada Google Hostname del agente."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    if (
        str(rule.get("id", "")) != "10036"
        or syscheck.get("path") != "/etc/hosts"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    match = re.fullmatch(
        r"\d+a\d+\n>[ \t]*(?P<line>[^\r\n]+)",
        diff.rstrip("\r\n"),
    )
    if not match:
        return False

    entry = re.fullmatch(
        r"(?P<ip>(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})"
        r"[ \t]+(?P<hostname>[A-Za-z0-9][A-Za-z0-9.-]*)"
        r"[ \t]+(?P<alias>[A-Za-z0-9][A-Za-z0-9._-]*)"
        r"[ \t]+# Added by Google - Hostname",
        match.group("line").strip(),
    )
    if not entry or str(agent.get("ip", "")).strip() != entry.group("ip"):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0
    parent_name = str(process.get("parent_name") or "").strip()
    parent_matches = (
        parent_name == "/usr/bin/bash"
        or (parent_name.upper() in ("", "N/A", "UNKNOWN") and parent_pid_valid)
    )

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/sed"
        and process_pid_valid
        and parent_pid_valid
        and parent_matches
        and process.get("cwd") == "/"
    )


def _is_expected_imunify360_cron_update(alert_json):
    """Reconoce el splay cron de Imunify360 con el watchdog sin cambios."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10035"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/cron.d/imunify360"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    match = re.fullmatch(
        r"3c3\n<[ \t]*(?P<old>[^\r\n]+)\n---\n>[ \t]*(?P<new>[^\r\n]+)",
        diff.rstrip("\r\n"),
    )
    if not match:
        return False

    old_ok = re.fullmatch(
        r"13[ \t]+\*[ \t]+\*[ \t]+\*[ \t]+\*"
        r"[ \t]+root[ \t]+/usr/sbin/imunify360-watchdog"
        r"[ \t]+1200[ \t]+>/dev/null[ \t]+2>&1",
        match.group("old").strip(),
    )
    new_ok = re.fullmatch(
        r"3[ \t]+\*[ \t]+\*[ \t]+\*[ \t]+\*"
        r"[ \t]+root[ \t]+bash -c 'sleep \$\(\(RANDOM \\?% 1200\)\)';"
        r"[ \t]*/usr/sbin/imunify360-watchdog[ \t]+1200"
        r"[ \t]+>/dev/null[ \t]+2>&1",
        match.group("new").strip(),
    )
    if not old_ok or not new_ok:
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if mode == "scheduled":
        return True
    if mode != "whodata":
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/rm"
        and process.get("parent_name") == "/usr/bin/bash"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and str(parent_pid or "").isdigit()
        and int(parent_pid) > 0
        and process.get("cwd") == "/root"
    )


def _is_expected_jetapps_cron_reschedule(alert_json):
    """Reconoce solo la reprogramacion del cron automatico de JetApps.

    Exige regla 10035, ruta exacta, una sola linea modificada, comando intacto
    y cambio limitado a minuto/hora. Acepta realtime sin auditoria o Who-Data
    con la identidad root/bash -> Python 3.9 observada. Fail-open ante cualquier
    dato ausente o distinto.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10035"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/cron.d/jetapps"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if mode not in ("realtime", "whodata"):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    diff = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    match = re.fullmatch(
        r"\d+c\d+\n<[ \t]*(?P<old>[^\r\n]+)\n---\n>[ \t]*(?P<new>[^\r\n]+)",
        diff,
    )
    if not match:
        return False

    cron_line = re.compile(
        r"(?P<minute>[0-5]?\d)[ \t]+"
        r"(?P<hour>(?:[01]?\d|2[0-3]))[ \t]+\*[ \t]+\*[ \t]+\*"
        r"[ \t]+root[ \t]+(?P<command>.+)"
    )
    old_line = cron_line.fullmatch(match.group("old").strip())
    new_line = cron_line.fullmatch(match.group("new").strip())
    if not old_line or not new_line:
        return False

    command_pattern = (
        r"yum[ \t]+-y[ \t]+update[ \t]+jetapps"
        r"[ \t]+--disablerepo=\*[ \t]+--enablerepo=jetapps"
        r"[ \t]+>[ \t]*/dev/null[ \t]+2>&1"
        r"[ \t]+&&[ \t]+/usr/bin/jetapps[ \t]+--autoupdate"
        r"[ \t]+>[ \t]*/dev/null[ \t]+2>&1"
    )
    old_command = old_line.group("command")
    if (
        old_command != new_line.group("command")
        or re.fullmatch(command_pattern, old_command) is None
        or (old_line.group("minute"), old_line.group("hour"))
        == (new_line.group("minute"), new_line.group("hour"))
    ):
        return False

    if mode == "realtime":
        # El evento observado en realtime no incluye atribucion Who-Data.
        return not syscheck.get("audit")

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/bash"
        and process.get("parent_name") == "/usr/bin/python3.9"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and str(parent_pid or "").isdigit()
        and int(parent_pid) > 0
        and process.get("cwd") == "/"
    )


def _is_expected_imunify_agent_proxy_symlink_cleanup(alert_json):
    """Reconoce la retirada programada del enlace de activacion de Imunify."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    return (
        isinstance(rule, dict)
        and str(rule.get("id", "")) == "10044"
        and isinstance(syscheck, dict)
        and syscheck.get("path")
        == "/etc/systemd/system/multi-user.target.wants/imunify-agent-proxy.service"
        and str(syscheck.get("mode", "")).lower() == "scheduled"
        and str(syscheck.get("event", "")).lower() == "deleted"
    )


def _is_expected_imunify_cron_cleanup(alert_json):
    """Reconoce limpieza realtime de cron auxiliares propios de Imunify360.

    La excepcion cubre el cron temporal del notifier y las tareas de los
    componentes WAFD/WebShield. No depende del agente, IP, hash concreto,
    nombre de tarea completo ni datos variables del inode. Se limita a
    eliminaciones realtime bajo /etc/cron.d y sin Who-Data.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10045"
        or not isinstance(syscheck, dict)
        or str(syscheck.get("mode", "")).lower() != "realtime"
        or str(syscheck.get("event", "")).lower() != "deleted"
        or syscheck.get("audit")
    ):
        return False

    path = str(syscheck.get("path", "")).strip()
    allowed_patterns = (
        r"/etc/cron\.d/imunify-notifier;[0-9a-fA-F]{8}",
        r"/etc/cron\.d/imunify360-(?:wafd|webshield)-[A-Za-z0-9][A-Za-z0-9_.-]*(?:;[0-9a-fA-F]{8})?",
    )
    return any(re.fullmatch(pattern, path) is not None for pattern in allowed_patterns)


def _is_expected_cloudlinux_xray_cron_reschedule(alert_json):
    """Reconoce solo el cambio horario de los dos crons de consejos Xray."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10035"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") not in (
            "/etc/cron.d/xray_wp_plugin_install",
            "/etc/cron.d/xray_update_advices_metadata",
        )
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    match = re.fullmatch(
        r"1c1\n<[ \t]*(?P<old>[^\r\n]+)\n---\n>[ \t]*(?P<new>[^\r\n]+)",
        diff.rstrip("\r\n"),
    )
    if not match:
        return False

    path = syscheck.get("path")
    if path == "/etc/cron.d/xray_wp_plugin_install":
        command_pattern = (
            r"\( umask 077; /usr/bin/flock -n "
            r"/var/run/xray_sa_plugin\.cronlock -c "
            r"'umask 0022; exec /usr/sbin/cl-smart-advice "
            r"wordpress-plugin-install' \) &> /dev/null"
        )
    else:
        command_pattern = (
            r"\( umask 077; /usr/bin/flock -n "
            r"/var/run/xray_upd_metadata\.cronlock -c "
            r"'umask 0022; exec /usr/sbin/cl-smart-advice "
            r"update-advices-metadata' \) &> /dev/null"
        )

    cron_pattern = re.compile(
        r"(?P<minute>[0-5]?\d)[ \t]+"
        r"(?P<hour>(?:[01]?\d|2[0-3]))[ \t]+\*[ \t]+\*[ \t]+\*"
        r"[ \t]+root[ \t]+(?P<command>.+)"
    )
    old_line = cron_pattern.fullmatch(match.group("old").strip())
    new_line = cron_pattern.fullmatch(match.group("new").strip())
    if (
        not old_line
        or not new_line
        or old_line.group("command") != new_line.group("command")
        or re.fullmatch(command_pattern, old_line.group("command")) is None
        or (old_line.group("minute"), old_line.group("hour"))
        == (new_line.group("minute"), new_line.group("hour"))
    ):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/bash"
        and process.get("parent_name") == "/usr/bin/bash"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and str(parent_pid or "").isdigit()
        and int(parent_pid) > 0
        and process.get("cwd") == "/"
    )


def _is_expected_imunify_csf_allow_temp_churn(alert_json):
    """Reconoce cambios en copias temporales csf.allow usadas por Imunify."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10037"
        or not isinstance(syscheck, dict)
        or re.fullmatch(
            r"/etc/csf/csf\.allow\.[A-Za-z0-9]{6}",
            str(syscheck.get("path", "")),
        ) is None
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    actor_ok = (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") in ("/usr/bin/chmod", "/usr/bin/sed")
        and process.get("parent_name") == "/usr/bin/bash"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and str(parent_pid or "").isdigit()
        and int(parent_pid) > 0
        and process.get("cwd") == "/"
    )
    if not actor_ok:
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff.strip():
        # El temporal puede registrar un cambio FIM de metadatos/hashes al
        # preparar la copia, sin diff de texto; nunca es el csf.allow activo.
        return True

    lines = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")
    deleted_entries = 0
    ipv4 = (
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    )
    for line in lines:
        if re.fullmatch(r"\d+(?:,\d+)?d\d+(?:,\d+)?", line):
            continue
        if line.startswith("< ") and re.fullmatch(
            r"tcp\|out\|d=443\|d=" + ipv4 + r" # csf_tool: imunify360 server",
            line[2:],
        ):
            deleted_entries += 1
            continue
        return False

    return deleted_entries > 0


def _is_expected_imunify_csf_pignore_newline(alert_json):
    """Reconoce el salto de linea inocuo anexado a csf.pignore por el actualizador."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10037"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/csf/csf.pignore"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    diff = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    if re.fullmatch(r"\d+a\d+\n>[ \t]*", diff) is None:
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/bash"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
    )


def _is_expected_csf_allow_reorder(alert_json):
    """Reconoce el movimiento de una misma regla manual dentro de csf.allow."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    if (
        str(rule.get("id", "")) != "10037"
        or agent.get("name") != "server26.example.invalid"
        or str(agent.get("ip", "")) != "203.0.113.12"
        or syscheck.get("path") != "/etc/csf/csf.allow"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    match = re.fullmatch(
        r"\d+a\d+\n>[ \t]*(?P<added>[^\r\n]+)\n"
        r"\d+d\d+\n<[ \t]*(?P<removed>[^\r\n]+)",
        diff.rstrip("\r\n"),
    )
    if not match or match.group("added").strip() != match.group("removed").strip():
        return False

    ipv4 = (
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    )
    entry_pattern = (
        r"(?P<ip>" + ipv4 + r")[ \t]+# Manually allowed: (?P=ip)"
        r"[ \t]+\([A-Z]{2}/[^)\r\n]+\)[ \t]+-[ \t]+"
        r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[ \t]+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ \t]+"
        r"(?:0[1-9]|[12][0-9]|3[01]| [1-9])[ \t]+"
        r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9][ \t]+"
        r"20[0-9]{2}"
    )
    if re.fullmatch(entry_pattern, match.group("added").strip()) is None:
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False
    user = audit.get("user", {})
    effective_user = audit.get("effective_user", {})
    process = audit.get("process", {})
    if not all(isinstance(item, dict) for item in (user, effective_user, process)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/mv"
        and process.get("parent_name") == "/usr/bin/bash"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and str(parent_pid or "").isdigit()
        and int(parent_pid) > 0
        and process.get("cwd") == "/"
    )


def _is_expected_inventory_fwupd_refresh_discovery(alert_json):
    """Reconoce la primera observacion de la cuenta de servicio fwupd-refresh."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    data = alert_json.get("data", {})
    if not all(isinstance(item, dict) for item in (rule, agent, data)):
        return False

    return (
        str(rule.get("id", "")) == "100315"
        and agent.get("name") == "dns01.example.invalid"
        and str(agent.get("ip", "")) == "192.0.2.3"
        and data.get("type") == "dbsync_users"
        and data.get("operation") == "INSERTED"
        and data.get("user_name") == "fwupd-refresh"
        and str(data.get("user_uid", "")) == "62803"
        and str(data.get("user_group_id", "")) == "62803"
        and data.get("user_groups") == "fwupd-refresh"
        and data.get("user_shell") == "/usr/sbin/nologin"
        and data.get("user_home") == "/"
        and data.get("user_password_status") == "locked"
        and str(data.get("user_created", "")) == "0"
    )


def _log_expected_inventory_and_exit(alert_json, reason):
    """Registra una supresion de notificacion de inventario, sin borrar la alerta."""
    agent = alert_json.get("agent", {})
    rule = alert_json.get("rule", {})
    try:
        with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
            logf.write(
                "INFO custom-orangebox-email: "
                f"{reason}; mail suppressed, Wazuh alert retained "
                f"agent={agent.get('name', 'unknown')} "
                f"rule={rule.get('id', 'unknown')} "
                f"user={alert_json.get('data', {}).get('user_name', 'unknown')}\n"
            )
    except OSError:
        pass
    sys.exit(0)


def _is_expected_imunify_manual_handler_update(alert_json):
    """Reconoce solo la migracion conocida del cron de Imunify360.

    La excepcion exige regla 10035, ruta exacta, modo scheduled y el diff
    completo conocido que reemplaza run-with-intensity por nice/ionice.
    Cualquier variacion adicional o futura queda fuera de la excepcion.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    if not isinstance(rule, dict) or str(rule.get("id", "")) != "10035":
        return False

    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/cron.d/imunify-manual-handler"
        or str(syscheck.get("mode", "")).lower() != "scheduled"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff:
        return False

    lines = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")

    # El cambio observado reemplaza exactamente las lineas 3-8 por 3-12:
    # seis lineas anteriores, separador y diez lineas nuevas.
    if len(lines) != 18 or lines[0] != "3,8c3,12" or lines[7] != "---":
        return False

    old_lines = lines[1:7]
    new_lines = lines[8:18]
    if not all(line.startswith("< ") for line in old_lines):
        return False
    if not all(line.startswith("> ") for line in new_lines):
        return False

    old_content = [line[2:] for line in old_lines]
    new_content = [line[2:] for line in new_lines]

    expected_old_comments = [
        "# Hourly malware clean-up. It cleans by default. The feature flag sc_cleanup_prevent holds a",
        "# host back: with it the run changes none of the host's files (it still truncates our own",
        "# quarantine), reports nothing to Sentry and only publishes",
        "# its counters (dry_run=1).",
        "# Kill switch: touch /var/imunify360/manual-handler.disabled",
    ]
    expected_new_comments = [
        "# Hourly pass of imunify-manual-handler, the runner of feature-flag-gated one-off jobs:",
        "# pkg-update (pkg_update_bypass flag) and the SC malware clean-up. The clean-up cleans by",
        "# default. The feature flag sc_cleanup_prevent holds a host back: with it the run changes none",
        "# of the host's files (it still truncates our own quarantine), reports nothing to Sentry and",
        "# only publishes its counters (dry_run=1).",
        "# Kill switch for every plugin: touch /var/imunify360/manual-handler.disabled",
        "# nice/ionice, not run-with-intensity: on CloudLinux that tool resets LVE 255, which the agent's",
        "# malware scans share, to this job's limits and throttles every scan running at the time",
        "# (DEF-57287). The values are the ones its nice backend uses for intensity 2.",
    ]

    if old_content[:5] != expected_old_comments:
        return False
    if new_content[:9] != expected_new_comments:
        return False

    # Se permiten diferencias de espaciado del cron, pero no de horario,
    # usuario, ejecutable, argumentos, splay ni redireccionamiento.
    old_command = (
        r"7\s+\*\s+\*\s+\*\s+\*\s+root\s+"
        r"test -x /usr/libexec/imunify-manual-handler && "
        r"/usr/libexec/run-with-intensity run --intensity-cpu 2 "
        r"--intensity-io 2 --key manual-handler "
        r"/usr/libexec/imunify-manual-handler --splay 30m "
        r">/dev/null 2>&1"
    )
    new_command = (
        r"7\s+\*\s+\*\s+\*\s+\*\s+root\s+"
        r"test -x /usr/libexec/imunify-manual-handler && "
        r"nice -n 5 ionice -c 2 -n 5 -t "
        r"/usr/libexec/imunify-manual-handler --splay 30m "
        r">/dev/null 2>&1"
    )

    return (
        re.fullmatch(old_command, old_content[5]) is not None
        and re.fullmatch(new_command, new_content[9]) is not None
    )




def _is_expected_cpanel_perl_whodata(syscheck):
    """Valida una operacion root ejecutada por el Perl empaquetado con cPanel.

    No depende del nombre del padre, del directorio de trabajo ni del numero
    de version de Perl: cPanel cambia esos detalles entre releases y wrappers.
    La excepcion queda acotada por la ruta/regla que invoca este helper y por
    el grupo cpanel/DNS validado antes de su despacho.
    """
    if not isinstance(syscheck, dict) or str(syscheck.get("mode", "")).lower() != "whodata":
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(isinstance(item, dict) for item in (user, process, effective_user)):
        return False

    process_pid = process.get("id")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and re.fullmatch(
            r"/usr/local/cpanel/3rdparty/perl/[0-9]+/bin/perl",
            str(process.get("name", "")),
        ) is not None
        and process_pid_valid
    )


def _is_expected_cpanel_analytics_cron_churn(alert_json):
    """Reconoce la retirada/recreacion del cron de Analytics, incluido realtime."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    mode = str(syscheck.get("mode", "")).lower() if isinstance(syscheck, dict) else ""
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10035"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/cron.d/cpanel-analytics"
        or mode not in ("whodata", "realtime")
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff.strip():
        return False

    match = re.fullmatch(
        r"1c1\n<[ \t]*(?P<old>[^\r\n]*)\n---\n>[ \t]*(?P<new>[^\r\n]*)",
        diff.rstrip("\r\n"),
    )
    if not match:
        return False

    old_line = match.group("old").strip()
    new_line = match.group("new").strip()
    cron_line = re.compile(
        r"(?:[0-5]?\d)[ \t]+(?:[01]?\d|2[0-3])[ \t]+"
        r"\*[ \t]+\*[ \t]+\*[ \t]+root[ \t]+"
        r"/usr/local/cpanel/scripts/gather_update_log_stats[ \t]+"
        r"--logfile[ \t]+/var/cpanel/updatelogs/last[ \t]+"
        r"--upload[ \t]+>[ \t]*/dev/null[ \t]+2>&1"
    )

    expected_transition = (
        (cron_line.fullmatch(old_line) is not None and not new_line)
        or (not old_line and cron_line.fullmatch(new_line) is not None)
    )
    if not expected_transition:
        return False

    if mode == "whodata":
        return _is_expected_cpanel_perl_whodata(syscheck)

    # La politica FIM usa realtime para este cron y el evento observado no
    # contiene auditoria; el diff completo mantiene intacto el comando.
    audit = syscheck.get("audit")
    return not audit


def _is_expected_cpanel_analytics_lock_cleanup(alert_json):
    """Reconoce lockfiles temporales de Analytics en who-data o realtime."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    mode = str(syscheck.get("mode", "")).lower() if isinstance(syscheck, dict) else ""
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10045"
        or not isinstance(syscheck, dict)
        or mode not in ("whodata", "realtime")
        or str(syscheck.get("event", "")).lower() != "deleted"
    ):
        return False

    path = str(syscheck.get("path", ""))
    if re.fullmatch(
        r"/etc/cron\.d/cpanel-analytics\.lock"
        r"(?:-[0-9a-f]{8,14}-[0-9a-f]{8,14}-[0-9a-f]{4,8})?",
        path,
    ) is None:
        return False

    if mode == "whodata":
        return _is_expected_cpanel_perl_whodata(syscheck)
    return not syscheck.get("audit")


def _is_expected_cpanel_comet_runtime_churn(alert_json):
    """Reconoce rotaciones operacionales de los archivos cron/systemd de Comet en cPanel.

    Comet reescribe, retira y recrea estos archivos durante actualizaciones.
    No se comparan hashes, tamanos, comentarios, orden de lineas ni el diff
    completo: esos detalles cambian entre releases. La frontera es una
    allowlist de rutas y la correspondencia regla/evento FIM; el dispatcher
    exige ademas que el agente pertenezca al grupo cpanel o DNS.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if not isinstance(rule, dict) or not isinstance(syscheck, dict):
        return False

    rule_id = str(rule.get("id", ""))
    expected = {
        "10035": ("cron", {"modified", "added", "created"}),
        "10045": ("cron", {"deleted"}),
        "10034": ("systemd", {"modified", "added", "created"}),
        "10044": ("systemd", {"deleted"}),
    }.get(rule_id)
    if expected is None:
        return False

    category, allowed_events = expected
    path = str(syscheck.get("path", "")).strip()
    suffix = r"(?:;[0-9a-fA-F]{6,16})?"
    cron_path = re.fullmatch(
        r"/etc/cron\.d/(?:backup_jobs_helper|comet_account_capture|"
        r"comet_license_sync|comet_runtime_compat)" + suffix,
        path,
    ) is not None
    systemd_path = re.fullmatch(
        r"/etc/systemd/system/(?:"
        r"backup-tool\.service\.d/50-(?:cpanel-nice|tmpdir)\.conf|"
        r"comet-license-sync\.(?:path|service)|"
        r"paths\.target\.wants/comet-license-sync\.path"
        r")" + suffix,
        path,
    ) is not None

    if category == "cron" and not cron_path:
        return False
    if category == "systemd" and not systemd_path:
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if mode and mode not in ("scheduled", "realtime", "whodata"):
        return False

    event = str(syscheck.get("event", "")).lower()
    if event and event not in allowed_events:
        return False

    return True


def _is_expected_systemd_service_unit_deletion(alert_json):
    """Reconoce eliminaciones de unidades .service bajo /etc/systemd.

    Es una excepcion global de correo para la regla 10044: acepta cualquier
    unidad .service dentro de /etc/systemd/system o /etc/systemd/user,
    incluidos enlaces en subdirectorios *.wants y sufijos FIM ;<hex> de
    6 a 16 caracteres que Wazuh agrega al path.

    No depende del agente, grupos, modo FIM ni atribucion Who-Data: esos datos
    varian entre realtime, scheduled y whodata. La alerta original se conserva
    en Wazuh; solo se suprime el email. No cubre drop-ins, temporales dpkg,
    archivos de configuracion ni otros tipos de unidad.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if not isinstance(rule, dict) or not isinstance(syscheck, dict):
        return False

    path = syscheck.get("path")
    if not isinstance(path, str):
        return False

    return (
        str(rule.get("id", "")) == "10044"
        and str(syscheck.get("event", "")).lower() == "deleted"
        and re.fullmatch(
            r"/etc/systemd/(?:system|user)/(?:[^/;]+/)*[^/;]+"
            r"\.service(?:;[0-9a-fA-F]{6,16})?",
            path,
        ) is not None
    )


def _is_expected_socialbee_timer_cleanup(alert_json):
    """Reconoce el retiro de timers de inicializacion SocialBee/XOVI."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10044"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") not in (
            "/etc/systemd/system/timers.target.wants/initialize_socialbee_plugin.timer",
            "/etc/systemd/system/timers.target.wants/initialize_xovi_plugin.timer",
        )
        or str(syscheck.get("event", "")).lower() != "deleted"
    ):
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if mode == "realtime":
        return not syscheck.get("audit")
    if mode != "whodata":
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(isinstance(item, dict) for item in (user, process, effective_user)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/python3.12"
        and re.fullmatch(
            r"/usr/local/cpanel/3rdparty/perl/[0-9]+/bin/perl",
            str(process.get("parent_name", "")),
        ) is not None
        and process_pid_valid
        and parent_pid_valid
        and process.get("cwd") == "/"
    )


def _is_expected_bitninja_systemd_update(alert_json):
    """Reconoce solo la actualizacion conocida de bitninja.service en neo-webserver.

    La excepcion exige simultaneamente regla 10034, agente, archivo, evento
    FIM, modo Who-Data, identidad root, grupo bitninja y la cadena de procesos
    Python 3.9 -> bash observada. Cualquier dato ausente o distinto es fail-open.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    if (
        str(rule.get("id", "")) != "10034"
        or agent.get("name") != "webserver01.example.invalid"
        or syscheck.get("path") != "/etc/systemd/system/bitninja.service"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    group = audit.get("group", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(
        isinstance(item, dict)
        for item in (user, group, process, effective_user)
    ):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and group.get("name") == "bitninja"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/python3.9"
        and process.get("parent_name") == "/usr/bin/bash"
        and process_pid_valid
        and parent_pid_valid
        and process.get("cwd") == "/opt/bitninja"
    )


def _is_expected_bitninja_systemd_update_webserver02(alert_json):
    """Reconoce la actualizacion exacta de bitninja.service en webserver02.example.invalid.

    La excepcion exige el diff completo observado, evento Who-Data y la cadena
    root -> Python 3.9 -> bash ejecutada desde /opt/bitninja. Cualquier cambio
    adicional, otro agente o contexto distinto opera fail-open.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    if (
        str(rule.get("id", "")) != "10034"
        or agent.get("name") != "webserver02.example.invalid"
        or syscheck.get("path") != "/etc/systemd/system/bitninja.service"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    expected_diff_lines = [
        "13c13",
        "< # until the parent finishes sequential shutdown (shutdown_total_timeout=80s fits in 90s).",
        "---",
        "> # until the parent finishes sequential shutdown (shutdown_total_timeout=75s fits in 120s).",
        "23a24,31",
        "> # STB-2442: MemoryHigh is installed as a drop-in",
        "> # (/etc/systemd/system/bitninja.service.d/memory.conf) only when systemd >= 231",
        "> # and cgroup v2 unified. Value is max(60% of MemTotal, 1536M) as a fixed MiB",
        "> # amount (e.g. MemoryHigh=1536M); floor 1.5 GB. Skip if that limit >= MemTotal.",
        "> # No MemoryMax/MemoryLimit: cgroup v1 MemoryLimit is a hard cap and would OOM-kill",
        "> # the agent. Old systemd (EL7/Debian 8/Ubuntu 16.04) must not see MemoryHigh in",
        "> # the main unit ('Unknown lvalue'). Recomputed on every package upgrade.",
        "> ",
        "29a38,40",
        "> ",
        "> # Cleanup: kill any leftover workers in bitninja_main cgroup if systemd timeout was exceeded",
        "> ExecStopPost=/bin/sh -c 'if [ -d /sys/fs/cgroup/bitninja_main ]; then for pid in $(cat /sys/fs/cgroup/bitninja_main/cgroup.procs 2>/dev/null); do kill -TERM \"$pid\" 2>/dev/null || true; done; sleep 1; for pid in $(cat /sys/fs/cgroup/bitninja_main/cgroup.procs 2>/dev/null); do kill -KILL \"$pid\" 2>/dev/null || true; done; fi'",
    ]
    diff = syscheck.get("diff")
    if not isinstance(diff, str):
        return False
    diff_lines = diff.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")
    if diff_lines != expected_diff_lines:
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    group = audit.get("group", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(
        isinstance(item, dict)
        for item in (user, group, process, effective_user)
    ):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and group.get("name") == "bitninja"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/python3.9"
        and process.get("parent_name") == "/usr/bin/bash"
        and process_pid_valid
        and parent_pid_valid
        and process.get("cwd") == "/opt/bitninja"
    )



def _is_expected_bitninja_dpkg_systemd_temp_cleanup(alert_json):
    """Reconoce la limpieza temporal de dpkg durante la actualización de BitNinja.

    Solo acepta la regla 10044, el agente webserver02.example.invalid, eventos
    Who-Data deleted sobre los cuatro nombres temporales observados de las
    unidades bitninja/bitninja-waf3 y la cadena root -> apt-get -> dpkg desde /.
    La alerta Wazuh se conserva; esta función solo evita el correo. Cualquier
    dato ausente o distinto opera fail-open.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    if (
        str(rule.get("id", "")) != "10044"
        or agent.get("name") != "webserver02.example.invalid"
        or str(agent.get("ip", "")).strip() != "192.0.2.3"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "deleted"
        or re.fullmatch(
            r"/etc/systemd/system/bitninja(?:-waf3)?\.service\.dpkg-(?:new|tmp)",
            str(syscheck.get("path", "")),
        ) is None
    ):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    group = audit.get("group", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(
        isinstance(item, dict)
        for item in (user, group, process, effective_user)
    ):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and group.get("name") == "root"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/dpkg"
        and process.get("parent_name") == "/usr/bin/apt-get"
        and process_pid_valid
        and parent_pid_valid
        and process.get("cwd") == "/"
    )


def _is_expected_ns1_cpanel_nftables_smtp_cycle_update(alert_json):
    """Fallback heredado para el evento nftables truncado de ns1.

    Solo se utiliza cuando Wazuh no entrega el diff de las tablas y el cambio
    queda representado por el cierre/newline del archivo. El filtro genérico
    anterior cubre las reescrituras con diff completo; esta compatibilidad
    conserva la transición histórica exacta y exige hashes, tamaños y
    atribución Who-Data completos. No es la excepción primaria ni se amplía
    a otros agentes o transiciones sin evidencia semántica.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    if (
        str(rule.get("id", "")) != "10037"
        or agent.get("name") != "dns01.example.invalid"
        or str(agent.get("ip", "")) != "192.0.2.3"
        or syscheck.get("path") != "/etc/sysconfig/nftables.conf"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    group = audit.get("group", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(isinstance(item, dict) for item in (user, group, process, effective_user)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    if not (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and str(process_pid or "").isdigit()
        and int(process_pid) > 0
        and str(parent_pid or "").isdigit()
        and int(parent_pid) > 0
    ):
        return False

    full_log = alert_json.get("full_log", "")
    if not isinstance(full_log, str) or not full_log:
        return False

    transitions = (
        {
            "before_size": "3935",
            "after_size": "2929",
            "old_md5": "c4c19182fea60769ef07d20a0e463218",
            "new_md5": "a56a0f61162e5c13ab9ed7cffdb60b28",
            "old_sha1": "57b456102a996f17c3a76bb62ff32e693d2f5f7c",
            "new_sha1": "52142fac34f5bc28a207f28608bebfcbddb40afc",
            "old_sha256": "0086da6d852409501984376cedf892380e8986a334cc54981ad56a62bbf51f8e",
            "new_sha256": "41dcf51f76b5376a586c378e0ae3d8f0716ee0425c6041c884f6441895a0a588",
            "operation": "cpanel_delete",
        },
        {
            "before_size": "2929",
            "after_size": "3936",
            "old_md5": "a56a0f61162e5c13ab9ed7cffdb60b28",
            "new_md5": "be24b63bcbfc5e929b46a87ab20ab545",
            "old_sha1": "52142fac34f5bc28a207f28608bebfcbddb40afc",
            "new_sha1": "e33c4a54c98af42c24f0e8cd4b244184a3eacc47",
            "old_sha256": "41dcf51f76b5376a586c378e0ae3d8f0716ee0425c6041c884f6441895a0a588",
            "new_sha256": "3493b6998c93a720382497f74e5ca1d7789d90af5cabfa606d99dbf472905308",
            "operation": "wazuh_restore",
        },
    )

    for expected in transitions:
        if str(syscheck.get("size_after", "")) != expected["after_size"]:
            continue
        if (
            str(syscheck.get("md5_after", "")) != expected["new_md5"]
            or str(syscheck.get("sha1_after", "")) != expected["new_sha1"]
            or str(syscheck.get("sha256_after", "")) != expected["new_sha256"]
        ):
            continue

        size_fragment = (
            f"Size changed from '{expected['before_size']}' "
            f"to '{expected['after_size']}'"
        )
        required_hashes = (
            expected["old_md5"],
            expected["new_md5"],
            expected["old_sha1"],
            expected["new_sha1"],
            expected["old_sha256"],
            expected["new_sha256"],
        )
        if size_fragment not in full_log or not all(
            f"'{value}'" in full_log for value in required_hashes
        ):
            continue

        diff = syscheck.get("diff")
        if expected["operation"] == "cpanel_delete":
            if not isinstance(diff, str):
                continue
            diff_lines = diff.replace("\r\n", "\n").replace("\r", "\n").splitlines()
            if diff_lines != [
                "103c103",
                "< }",
                "\\ No newline at end of file",
                "---",
                "> }",
            ]:
                continue

            process_name = str(process.get("name", ""))
            if not (
                group.get("name") == "root"
                and process_name == "/usr/local/cpanel/3rdparty/perl/542/bin/perl"
                and process.get("parent_name") == process_name
                and process.get("cwd") == "/"
            ):
                continue
            return True

        if diff not in (None, ""):
            continue
        if not (
            group.get("name") == "wazuh"
            and process.get("name") == "/var/ossec/bin/wazuh-syscheckd"
            and process.get("parent_name") == "/usr/lib/systemd/systemd"
            and str(parent_pid) == "1"
            and process.get("cwd") == "/var/ossec"
        ):
            continue
        return True

    return False


def _is_expected_csf_manual_allow_whostmgr_update(alert_json):
    """Reconoce una sola alta manual de IP en CSF desde la interfaz WHM."""
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10037"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/csf/csf.allow"
        or str(syscheck.get("mode", "")).lower() != "whodata"
    ):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff.strip():
        return False

    # Unicamente una linea agregada; la IP repetida en el comentario debe
    # ser identica a la IP autorizada. No se aceptan cambios ni borrados extra.
    ipv4 = (
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
        r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}"
    )
    addition = re.fullmatch(
        r"\d+a\d+\n>[ \t]*(?P<ip>" + ipv4 + r")"
        r"[ \t]+# Manually allowed: (?P=ip)"
        r"[ \t]+\((?P<geo>[A-Z]{2}/[^)\r\n]+)\)"
        r"[ \t]+-[ \t]+"
        r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[ \t]+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ \t]+"
        r"(?:0[1-9]|[12][0-9]|3[01]| [1-9])[ \t]+"
        r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9][ \t]+"
        r"20[0-9]{2}",
        diff.rstrip("\r\n"),
    )
    if not addition:
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(isinstance(item, dict) for item in (user, process, effective_user)):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and re.fullmatch(
            r"/usr/local/cpanel/3rdparty/perl/[0-9]+/bin/perl",
            str(process.get("name", "")),
        ) is not None
        and process.get("parent_name") == "/usr/local/cpanel/cpsrvd"
        and process_pid_valid
        and parent_pid_valid
        and process.get("cwd") == "/usr/local/cpanel/whostmgr/docroot"
    )


def _is_expected_sshd_pam_lock_cleanup(alert_json):
    """Reconoce la eliminación de lockfiles transitorios de SSHD en PAM.

    Es una excepción global de correo: no depende del agente, hostname,
    grupos, modo FIM, identidad del proceso, hashes ni formato interno del
    sufijo generado. La frontera es la regla de borrado 10043 y el basename
    reservado sshd.lock (con o sin sufijo temporal en el mismo directorio).
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10043"
        or not isinstance(syscheck, dict)
    ):
        return False

    path = str(syscheck.get("path", "")).strip()
    if re.fullmatch(
        r"/etc/pam\.d/sshd\.lock(?:-[A-Za-z0-9._-]+)?(?:;[0-9a-fA-F]{1,64})?",
        path,
    ) is None:
        return False

    # 10043 desciende de la regla nativa 553 (File deleted). Si el integrador
    # recibe el campo event, no debe contradecir esa semántica.
    event = str(syscheck.get("event", "")).strip().lower()
    return not event or event == "deleted"


def _is_expected_cpanel_exim_pam_temp_cleanup(alert_json):
    """Reconoce la limpieza realtime de temporales hermanos de PAM/Exim de cPanel.

    La ruta real de PAM (/etc/pam.d/exim) no se excluye. Solo se acepta el
    artefacto temporal con sufijo hexadecimal observado, bajo la regla de
    eliminación PAM 10043, en realtime y sin atribución Who-Data.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10043"
        or not isinstance(syscheck, dict)
        or str(syscheck.get("mode", "")).lower() != "realtime"
        or re.fullmatch(
            r"/etc/pam\.d/exim;[0-9a-f]{8}",
            str(syscheck.get("path", "")),
        ) is None
        or "audit" in syscheck
    ):
        return False

    # La regla 10043 hereda exclusivamente de 553 (File deleted). Algunos
    # payloads no serializan syscheck.event; si viene, debe confirmar deleted.
    event = str(syscheck.get("event", "")).strip().lower()
    return not event or event == "deleted"


def _is_expected_cpanel_nftables_smtp_restrictions_update(alert_json):
    """Reconoce el bloque completo de SMTP Restrictions generado por cPanel.

    La firma se basa en el contenido semantico de las dos tablas IPv4/IPv6,
    no en el agente, IP, UID fijo, hashes, tamaño, numeros de linea ni
    whitespace de indentacion. El UID del servicio SMTP se captura del propio
    bloque y debe repetirse de forma consistente en las dos cadenas IPv4.

    En modo scheduled se acepta solo la insercion completa sin auditoria.
    En Who-Data se conservan las atribuciones conocidas: Perl de cPanel para
    retirar el bloque y wazuh-syscheckd para restaurarlo. Un diff parcial,
    una tabla adicional o cualquier regla distinta opera fail-open.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    syscheck = alert_json.get("syscheck", {})
    if (
        not isinstance(rule, dict)
        or str(rule.get("id", "")) != "10037"
        or not isinstance(syscheck, dict)
        or syscheck.get("path") != "/etc/sysconfig/nftables.conf"
        or str(syscheck.get("event", "")).lower() != "modified"
    ):
        return False

    mode = str(syscheck.get("mode", "")).lower()
    if mode not in ("scheduled", "whodata"):
        return False

    diff = syscheck.get("diff")
    if not isinstance(diff, str) or not diff.strip():
        return False

    lines = diff.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    while lines and lines[-1] == "\\ No newline at end of file":
        lines.pop()

    if len(lines) != 31:
        return False

    header = lines[0]
    operation = None
    if re.fullmatch(r"\d+a\d+,\d+", header):
        match = re.fullmatch(r"\d+a(?P<first>\d+),(?P<last>\d+)", header)
        if not match or int(match.group("last")) - int(match.group("first")) + 1 != 30:
            return False
        marker = "> "
        operation = "add"
    else:
        match = re.fullmatch(r"(?P<first>\d+),(?P<last>\d+)d\d+", header)
        if not match or int(match.group("last")) - int(match.group("first")) + 1 != 30:
            return False
        marker = "< "
        operation = "delete"

    if any(not line.startswith(marker) for line in lines[1:]):
        return False

    content = [line[2:].strip() for line in lines[1:]]
    service_return = re.fullmatch(
        r"tcp dport \{ 25, 465, 587 \} ip daddr 127\.0\.0\.1 meta skuid ([0-9]+) return",
        content[4],
    )
    service_accept = re.fullmatch(
        r"tcp dport \{ 25, 465, 587 \} ip daddr 127\.0\.0\.1 meta skuid ([0-9]+) accept",
        content[12],
    )
    if not service_return or not service_accept:
        return False

    service_uid = service_return.group(1)
    if (
        service_uid != service_accept.group(1)
        or not service_uid.isdigit()
        or int(service_uid) < 1
        or int(service_uid) > 4294967294
        or str(int(service_uid)) != service_uid
    ):
        return False

    expected_lines = [
        "table ip cpanel_smtp_restrict {",
        "chain output_nat {",
        "type nat hook output priority dstnat; policy accept;",
        "tcp dport { 25, 465, 587 } meta skuid 0 return",
        f"tcp dport {{ 25, 465, 587 }} ip daddr 127.0.0.1 meta skuid {service_uid} return",
        "tcp dport { 25, 465, 587 } meta skgid 12 return",
        "tcp dport { 25, 465, 587 } redirect",
        "}",
        "",
        "chain output_filter {",
        "type filter hook output priority filter; policy accept;",
        "tcp dport { 25, 465, 587 } meta skuid 0 accept",
        f"tcp dport {{ 25, 465, 587 }} ip daddr 127.0.0.1 meta skuid {service_uid} accept",
        "tcp dport { 25, 465, 587 } meta skgid 12 accept",
        "}",
        "}",
        "table ip6 cpanel_smtp_restrict {",
        "chain output_nat {",
        "type nat hook output priority dstnat; policy accept;",
        "tcp dport { 25, 465, 587 } meta skuid 0 return",
        "tcp dport { 25, 465, 587 } meta skgid 12 return",
        "tcp dport { 25, 465, 587 } redirect",
        "}",
        "",
        "chain output_filter {",
        "type filter hook output priority filter; policy accept;",
        "tcp dport { 25, 465, 587 } meta skuid 0 accept",
        "tcp dport { 25, 465, 587 } meta skgid 12 accept",
        "}",
        "}",
    ]
    if content != expected_lines:
        return False

    # El evento scheduled del caso operacional no trae Who-Data. Se acepta
    # solo si cPanel incorpora las dos tablas completas, sin otros cambios.
    if mode == "scheduled":
        return operation == "add" and not syscheck.get("audit")

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    group = audit.get("group", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(
        isinstance(item, dict)
        for item in (user, group, process, effective_user)
    ):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0
    parent_pid_valid = str(parent_pid or "").isdigit() and int(parent_pid) > 0
    common_root = (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process_pid_valid
        and parent_pid_valid
    )
    if not common_root:
        return False

    if operation == "delete":
        process_name = str(process.get("name", ""))
        return (
            group.get("name") == "root"
            and re.fullmatch(
                r"/usr/local/cpanel/3rdparty/perl/[0-9]+/bin/perl",
                process_name,
            ) is not None
            and process.get("parent_name") == process_name
            and process.get("cwd") == "/"
        )

    return (
        operation == "add"
        and group.get("name") == "wazuh"
        and process.get("name") == "/var/ossec/bin/wazuh-syscheckd"
        and process.get("parent_name") == "/usr/lib/systemd/systemd"
        and str(parent_pid) == "1"
        and process.get("cwd") == "/var/ossec"
    )


def _is_expected_cpanel_guest_authorized_keys_sync(alert_json):
    """Suprime solo la sincronizacion de claves SSH de Google Guest Agent en cpanel01.

    La alerta FIM se conserva. La excepcion se limita al usuario operator, a su
    authorized_keys y a la cadena de proceso exacta observada en esa VM.
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    syscheck = alert_json.get("syscheck", {})
    if not all(isinstance(item, dict) for item in (rule, agent, syscheck)):
        return False

    rule_id = str(rule.get("id", ""))
    expected_events = {"10048": "modified", "10049": "deleted"}
    # Los eventos historicos no traian diff. Si una futura alerta incluye
    # contenido, conservar el correo para revisar las claves agregadas o quitadas.
    diff = syscheck.get("diff")
    if isinstance(diff, str) and diff.strip():
        return False
    if diff not in (None, "") and not isinstance(diff, str):
        return False
    if (
        agent.get("name") != "cpanel01.example.invalid"
        or str(agent.get("ip", "")) != "192.0.2.22"
        or rule_id not in expected_events
        or syscheck.get("path") != "/home/operator/.ssh/authorized_keys"
        or str(syscheck.get("mode", "")).lower() != "whodata"
        or str(syscheck.get("event", "")).lower() != expected_events[rule_id]
    ):
        return False

    audit = syscheck.get("audit", {})
    if not isinstance(audit, dict):
        return False

    user = audit.get("user", {})
    group = audit.get("group", {})
    process = audit.get("process", {})
    effective_user = audit.get("effective_user", {})
    if not all(
        isinstance(item, dict)
        for item in (user, group, process, effective_user)
    ):
        return False

    process_pid = process.get("id")
    parent_pid = process.get("ppid")
    process_pid_valid = str(process_pid or "").isdigit() and int(process_pid) > 0

    return (
        user.get("name") == "root"
        and str(user.get("id", "")) == "0"
        and group.get("name") == "root"
        and effective_user.get("name") == "root"
        and str(effective_user.get("id", "")) == "0"
        and process.get("name") == "/usr/bin/google_guest_agent"
        and process.get("parent_name") == "/usr/lib/systemd/systemd"
        and str(parent_pid) == "1"
        and process_pid_valid
        and process.get("cwd") == "/"
    )


def _cpanel_guest_allowed_read_path(path):
    """Permite solo arboles de configuracion y logs revisados en cpanel01."""
    if not isinstance(path, str) or not path.startswith("/"):
        return False

    allowed_exact = {
        "/etc/apache2",
        "/etc/apache2/conf",
        "/etc/apache2/conf.d",
        "/etc/apache2/conf.modules.d",
        "/etc/nginx",
        "/var/cpanel/templates",
    }
    allowed_prefixes = (
        "/etc/apache2/conf/",
        "/etc/apache2/conf.d/",
        "/etc/apache2/conf.modules.d/",
        "/etc/apache2/logs/",
        "/etc/nginx/",
        "/var/cpanel/templates/",
        "/home/operator/public_html/",
    )
    return path in allowed_exact or path.startswith(allowed_prefixes)


def _cpanel_guest_classify_allowed_sudo_command(command):
    """Devuelve la clase de una operacion conocida; None mantiene el correo."""
    if not isinstance(command, str):
        return None

    command = command.strip()
    if not command or "\n" in command or "\r" in command:
        return None

    # Busquedas de diagnostico: grep solo puede leer rutas conocidas de
    # configuracion/logs; no se aceptan archivos relativos ni rutas sensibles.
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        argv = []

    if argv and argv[0] == "/usr/bin/grep":
        # Dos comandos historicos tenian el patron con espacios sin comillas.
        # Se aceptan solo las variantes exactas sobre error_log.
        if re.fullmatch(
            r"/usr/bin/grep -a Nov 12 (?:19:0|18:3|1\[78\]:) /etc/apache2/logs/error_log",
            command,
        ):
            return "Apache error_log diagnostic search"

        if re.fullmatch(
            r"/usr/bin/grep -aiE larger than(?:\\?\|)content-length"
            r"(?:\\?\|)LimitRequestBody(?:\\?\|)request body "
            r"/etc/apache2/logs/error_log",
            command,
        ):
            return "Apache error_log request-size diagnostic search"

        # Los flags usados en los eventos revisados no consumen argumentos.
        index = 1
        while index < len(argv) and argv[index].startswith("-") and argv[index] != "-":
            if re.fullmatch(r"-[ainhrEcl]+", argv[index]) is None:
                return None
            index += 1

        # Primer argumento no-opcion = patron; el resto deben ser rutas
        # absolutas aprobadas. Cualquier ruta relativa o fuera de alcance
        # conserva el correo de seguridad.
        if index >= len(argv) - 1:
            return None
        pattern = argv[index]
        normalized_pattern = pattern.replace("\\\\|", "|").replace("\\|", "|")
        approved_patterns = {
            "proxy_read_timeout|proxy_send_timeout|client_body_timeout",
            "client_max_body_size",
            "SecRequestBody",
            "modsec2.user.conf",
            "LimitRequestBody|SecRequestBodyLimit",
            "LimitRequestBody|SecRequestBody",
            r"^\s*(LimitRequestBody|SecRequestBodyLimit|SecRequestBodyNoFilesLimit|FcgidMaxRequestLen|ProxyTimeout|Timeout|RequestReadTimeout)",
            "async-upload",
            "async-upload|modsec|body|w-meet",
        }
        if normalized_pattern not in approved_patterns:
            return None

        paths = argv[index + 1:]
        if paths and all(_cpanel_guest_allowed_read_path(item) for item in paths):
            return "read-only grep in approved Apache/Nginx/cPanel paths"
        return None

    # Pruebas de configuracion y operaciones de servicio observadas.
    exact_commands = {
        ("/usr/sbin/nginx", "-t"): "Nginx configuration test",
        ("/usr/local/cpanel/scripts/ea-nginx", "config", "--global"):
            "cPanel EA-Nginx global configuration operation",
        ("/usr/sbin/apachectl", "configtest"): "Apache configuration test",
        ("/scripts/restartsrv_httpd",): "cPanel Apache service restart",
        ("/usr/bin/tail", "-5", "/etc/apache2/logs/modsec_audit.log"):
            "ModSecurity audit log inspection",
        ("/usr/bin/ls", "/etc/apache2/logs/domlogs/"):
            "Apache domain-log directory inspection",
        ("/usr/bin/cat", "/etc/apache2/conf.d/modsec2.user.conf"):
            "ModSecurity configuration inspection",
    }
    command_key = tuple(argv)
    if command_key in exact_commands:
        return exact_commands[command_key]

    # Backups exactos de los dos archivos de configuracion revisados.
    if (
        len(argv) == 4
        and argv[0] == "/usr/bin/cp"
        and argv[1] == "-a"
        and argv[2] == "/etc/nginx/ea-nginx/settings.json"
        and re.fullmatch(
            r"/etc/nginx/ea-nginx/settings\.json\.bak-[0-9]{12}",
            argv[3],
        )
    ):
        return "EA-Nginx settings backup"

    if (
        len(argv) == 4
        and argv[0] == "/usr/bin/cp"
        and argv[1] == "-a"
        and argv[2] == "/etc/apache2/conf.d/modsec/modsec2.user.conf"
        and re.fullmatch(
            r"/etc/apache2/conf\.d/modsec/modsec2\.user\.conf\.bak-[0-9]{12}",
            argv[3],
        )
    ):
        return "ModSecurity configuration backup"

    # Un unico cambio conocido: client_max_body_size 128m -> 550m.
    # No se permiten otros sed, otros valores ni otros archivos.
    if re.fullmatch(
        r'/usr/bin/sed -i s/"client_max_body_size"\s*:\s*"128m"/'
        r'"client_max_body_size"\s*:\s*"550m"/ '
        r"/etc/nginx/ea-nginx/settings\.json",
        command,
    ):
        return "EA-Nginx client_max_body_size adjustment"

    # Intencionalmente no se incluye tee, editores, shell, interpretes,
    # chmod/chown/rm, herramientas de red ni otros comandos de escritura.
    return None


def _get_expected_cpanel_guest_sudo_operation(alert_json):
    """Identifica solo comandos allowlisted de operator en la VM cpanel01."""
    if not isinstance(alert_json, dict):
        return None

    rule = alert_json.get("rule", {})
    agent = alert_json.get("agent", {})
    if (
        not isinstance(rule, dict)
        or not isinstance(agent, dict)
        or str(rule.get("id", "")) != "10005"
        or agent.get("name") != "cpanel01.example.invalid"
        or str(agent.get("ip", "")) != "192.0.2.22"
    ):
        return None

    full_log = alert_json.get("full_log", "")
    if not isinstance(full_log, str):
        return None

    sudo_match = re.search(
        r"\bsudo\[\d+\]:\s+operator\s*:\s+"
        r"TTY=pts/[0-9]+\s*;\s*"
        r"PWD=/home/operator\s*;\s*"
        r"USER=root\s*;\s*"
        r"COMMAND=(?P<command>[^\r\n]+)$",
        full_log.strip(),
    )
    if not sudo_match:
        return None

    return _cpanel_guest_classify_allowed_sudo_command(sudo_match.group("command"))


def _log_expected_cpanel_guest_sudo_and_exit(alert_json, operation):
    """Audita la supresion del correo para una operacion aprobada de operator."""
    agent = alert_json.get("agent", {})
    rule = alert_json.get("rule", {})
    try:
        with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
            logf.write(
                "INFO custom-orangebox-email: approved third-party admin operation; "
                "mail suppressed, Wazuh alert retained "
                f"agent={agent.get('name', 'unknown')} "
                f"rule={rule.get('id', 'unknown')} "
                f"operation={operation}\n"
            )
    except OSError:
        pass
    sys.exit(0)


def _log_expected_fim_and_exit(alert_json, reason):
    """Registra la supresion de correo sin alterar la alerta almacenada en Wazuh."""
    syscheck = alert_json.get("syscheck", {})
    audit = syscheck.get("audit", {}) if isinstance(syscheck, dict) else {}
    process = audit.get("process", {}) if isinstance(audit, dict) else {}
    agent = alert_json.get("agent", {})
    rule = alert_json.get("rule", {})
    try:
        with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
            logf.write(
                "INFO custom-orangebox-email: "
                f"{reason}; mail suppressed, Wazuh alert retained "
                f"agent={agent.get('name', 'unknown')} "
                f"rule={rule.get('id', 'unknown')} "
                f"path={syscheck.get('path', 'unknown')} "
                f"process={process.get('name', 'unknown')}\n"
            )
    except OSError:
        pass
    sys.exit(0)


def _log_expected_managed_cgroup_oom_and_exit(alert_json):
    """Registra la supresion de correo y conserva la alerta original en Wazuh."""
    agent = alert_json.get("agent", {})
    rule = alert_json.get("rule", {})
    if not isinstance(agent, dict):
        agent = {}
    if not isinstance(rule, dict):
        rule = {}

    try:
        with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
            logf.write(
                "INFO custom-orangebox-email: managed cgroup OOM; "
                "mail suppressed, Wazuh alert retained "
                f"agent={agent.get('name', 'unknown')} "
                f"rule={rule.get('id', 'unknown')} "
                f"alert_id={alert_json.get('id', 'unknown')}\n"
            )
    except OSError:
        pass

    sys.exit(0)


# ============================================================
# CONFIGURACION
# ============================================================

# Ventana de agrupacion para alertas no inmediatas.
# 600 segundos = 10 minutos.
WINDOW_SECONDS = 600

# Directorio donde se almacenan temporalmente las alertas agrupadas.
BUFFER_DIR = "/tmp/wazuh_email_buffer"

# Estado persistente para controlar deduplicacion diaria de SSH.
STATE_DIR = "/var/ossec/logs/orangebox_email_state"
SSH_STATE_FILE = os.path.join(STATE_DIR, "ssh_notifications.json")

# Destinatario obligatorio de todas las alertas.
DEFAULT_ALERT_RECIPIENT = "operator@example.com"

# Identifica el evento sintético y la ruta donde el detector guarda su detalle completo.
VULNERABILITY_EVENT_TYPE = "orangebox_vulnerability_alert"
VULNERABILITY_DETAILS_DIR = "/var/ossec/logs/vulnerability-alerts/details"


# ============================================================
# ALERTAS POR GRUPO / CLIENTE
# ============================================================
#
# operator@example.com SIEMPRE recibe las alertas.
# Estas opciones solamente controlan destinatarios adicionales.
#
# La comparacion de grupos es CASE-INSENSITIVE:
#   CLIENTE_03 == CLIENTE_03 == CLIENTE_03
#
# Para agregar un cliente nuevo solamente hay que agregar una entrada
# aqui. No es necesario modificar ninguna otra parte del script.
#
# 1 = enviar al responsable del grupo
# 0 = NO enviar al responsable del grupo.
# ============================================================

CLIENT_GROUPS = {
    "CLIENTE_01": {
        "enabled": 0,
        "emails": [
            "cliente01@example.com",
        ],
    },

    "CLIENTE_02": {
        "enabled": 0,
        "emails": [
            "cliente02@example.com",
            "cliente02-alt@example.com",
        ],
    },

    "CLIENTE_03": {
        "enabled": 0,
        "emails": [
            "cliente03@example.com",
        ],
    },

    "CLIENTE_04": {
        "enabled": 1,
        "emails": [
            "cliente04@example.com",
        ],
    },

    "CLIENTE_05": {
        "enabled": 0,
        "emails": [
            "cliente05@example.com",
        ],
    },

    "CLIENTE_06": {
        "enabled": 0,
        "emails": [
            "cliente06@example.com",
        ],
    },

    "ORANGEBOX": {
        "enabled": 0,
        "emails": [],
    },
}



# ============================================================
# POLITICA DE ENVIO INMEDIATO
# ============================================================
#
# La politica tiene DOS capas:
#
# 1) Compatibilidad explicita por ID para reglas historicas/nativas.
# 2) Marca funcional "orangebox_immediate" en rule.groups.
#
# La segunda es la politica preferida: una regla nueva de alta
# prioridad se marca en el XML y automaticamente queda fuera del
# buffer, sin tener que editar este script.
#
# IMPORTANTE:
#   El tratamiento de firewall-drop se determina leyendo los selectores
#   reales (rules_id, rules_group y level) de ossec.conf mediante el modulo
#   orangebox_active_response. No se mantiene una lista paralela de IDs.
#
IMMEDIATE_RULES = {
    # Reglas historicas / nativas que no podemos marcar todas desde
    # OrangeBox (por ejemplo 5715).
    "5715",

    # Compatibilidad con reglas OrangeBox existentes.
    "10001",
    "10004",
    "10005",
    "10008",
    "10009",

    # IOC nativos de autenticación exitosa y ataque web crítico.
    # Deben notificarse inmediatamente, aunque tengan firewall-drop configurado.
    "99903",
    "99906",
    "99910",
    "99912",
    "99913",
    "99920",
}

IMMEDIATE_RULE_GROUP = "ORANGEBOX_IMMEDIATE"


# ============================================================
# FIREWALL-DROP: DETECCION DINAMICA, SIN LISTA DE IDS
# ============================================================
#
# El integrador no mantiene una lista paralela de rule IDs.
# Para cada alerta usa rule.id del JSON y consulta los bloques
# active-response habilitados en /var/ossec/etc/ossec.conf.
# Si firewall-drop está asociado a esa regla, obtiene el timeout
# configurado y suprime el correo individual.
#
# La ejecución real se audita mediante el evento nativo 651 que
# Wazuh genera al ejecutar firewall-drop. Tenerlo configurado no
# es, por sí solo, prueba de que el bloqueo se ejecutó.
#
# ============================================================
# REGLAS SIN CORREO
# ============================================================
#
# Estas reglas siguen generando la alerta Wazuh.
# Solamente se evita el correo de la integracion.
#
# 10051 = correlacion de sondeos PHP2Shell/PEAR repetidos desde una IP no IOC.
#         Conserva nivel 12 y firewall-drop local por 24 horas; solo omite el correo.
# 10055 = URL larga con wrapper unix y callback HTTP/OAST.
#         Conserva nivel 14 y firewall-drop; solo omite el correo individual.
# 10059 = enumeracion automatizada de PHP bajo wp-content/uploads.
#         Conserva nivel 14 y Active Response; solo omite el correo individual.
# 10455 = posible DDoS distribuido.
#
NO_EMAIL_RULES = {
    "10051",
    "10055",
    "10059",
    "10455",
}


# ============================================================
# FUNCIONES AUXILIARES
# ============================================================

def ensure_directories():
    """
    Crea los directorios necesarios si no existen.
    """

    os.makedirs(BUFFER_DIR, exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)


def safe_int(value, default=0):
    """
    Convierte un valor a entero sin provocar excepciones.
    """

    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def esc(value):
    """
    Escapa contenido para HTML.

    Esto es importante porque full_log, diff, rutas, etc.
    pueden contener caracteres especiales.
    """

    if value is None:
        return ""

    return html.escape(str(value))



def format_log_for_html(value):
    """Escapa el log para HTML sin insertar saltos de linea artificiales.

    Conserva los saltos originales. El wrapping visual depende del cliente
    de correo y del ancho disponible; no se cortan tokens por bloques fijos.
    """
    return html.escape(str(value or ""))


def load_json_file(path):
    """
    Carga un JSON desde disco.
    """

    with open(path, "r") as f:
        return json.load(f)


def save_json_file(path, data):
    """
    Guarda un JSON de forma segura.
    """

    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def normalize_group_name(value):
    """Normaliza grupos sin depender de mayusculas/minusculas."""
    return str(value or "").strip().upper()


def normalize_group_list(raw_groups):
    """Normaliza una lista de grupos y elimina DEFAULT/duplicados."""
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    elif not isinstance(raw_groups, list):
        raw_groups = []

    result = []
    seen = set()

    # Normaliza cada nombre recibido y conserva solo grupos válidos, sin DEFAULT ni duplicados.
    for group in raw_groups:
        key = normalize_group_name(group)

        if not key or key == "DEFAULT":
            continue

        if key not in seen:
            seen.add(key)
            result.append(key)

    return result


def get_agent_groups_from_manager(agent_id):
    """
    Recupera los grupos efectivos del agente directamente desde el
    manager cuando el alerta no los incluye.

    Wazuh expone esta informacion mediante agent_groups -s -i.
    """
    agent_id = str(agent_id or "").strip()

    if not agent_id or agent_id == "000":
        return []

    try:
        result = subprocess.run(
            ["/var/ossec/bin/agent_groups", "-s", "-i", agent_id],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    output = result.stdout or ""

    # Formato habitual:
    #   has the group: '[u'CLIENTE_04', u'default']'
    # y versiones:
    #   belongs to groups: default, CLIENTE_04
    import re

    match = re.search(r"\[([^\]]*)\]", output)

    if match:
        raw_groups = re.findall(
            r'''(?:u)?['"]([^'"]+)['"]''',
            match.group(1)
        )
        # Algunas versiones muestran el nombre del grupo con puntuación
        # de cierre (por ejemplo, "CLIENTE_05." o "default.").
        return normalize_group_list(
            [group.strip().rstrip(".,;:") for group in raw_groups]
        )

    match = re.search(
        r"belongs to groups?:\s*(.+)$",
        output,
        flags=re.IGNORECASE | re.MULTILINE,
    )

    if match:
        return normalize_group_list(
            [group.strip().rstrip(".,;:") for group in match.group(1).split(",")]
        )

    return []


def get_agent_ip_from_manager(agent_id):
    """Fallback para agentes cuyo documento de vulnerabilidad no incluye agent.ip."""
    agent_id = str(agent_id or "").strip()
    if not agent_id or agent_id == "000":
        return ""
    try:
        result = subprocess.run(
            ["/var/ossec/bin/agent_control", "-i", agent_id],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    import re
    match = re.search(r"\bIP(?:\s+address)?:\s*([^\s,]+)", result.stdout or "", flags=re.IGNORECASE)
    if not match:
        return ""
    address = match.group(1).strip()
    if address.lower() in {"any", "unknown", "n/a", "not", "none"}:
        return ""
    return address



def extract_agent_groups(alert_json):
    """
    Obtiene los grupos del agente real de la alerta.

    En eventos de vulnerabilidad, la alerta se origina en el manager (agente
    000), pero data.affected_agent.id identifica al endpoint afectado.
    """
    event_data = alert_json.get("data", {})
    if isinstance(event_data, dict) and event_data.get("event_type") == VULNERABILITY_EVENT_TYPE:
        affected_agent = event_data.get("affected_agent", {})
        if isinstance(affected_agent, dict):
            result = normalize_group_list(affected_agent.get("groups", []))
            if result:
                return result
            return get_agent_groups_from_manager(affected_agent.get("id", ""))
        return []

    agent = alert_json.get("agent", {})
    if not isinstance(agent, dict):
        return []

    raw_groups = agent.get("groups", [])
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    elif not isinstance(raw_groups, list):
        raw_groups = []

    singular = agent.get("group", "")
    if singular:
        raw_groups.append(singular)

    result = normalize_group_list(raw_groups)
    if result:
        return result
    return get_agent_groups_from_manager(agent.get("id", ""))


def _is_managed_cpanel_dns_agent(alert_json):
    """True solo para agentes miembros de los grupos funcionales cpanel o DNS.

    extract_agent_groups usa agent.groups cuando viene en la alerta y consulta
    agent_groups -s -i como fallback. Si el grupo no puede resolverse, no se
    aplica ninguna excepcion de CLIENTE_03 (fail-open).
    """
    if not isinstance(alert_json, dict):
        return False

    groups = extract_agent_groups(alert_json)
    if not isinstance(groups, list):
        return False

    return any(str(group).strip().upper() in ("CPANEL", "DNS") for group in groups)


def _is_expected_managed_cgroup_oom(alert_json):
    """Reconoce OOM de memoria cgroup para agentes de grupos funcionales cPanel/DNS.

    Solo filtra el correo de la regla 5108 cuando full_log contiene la firma
    especifica de memoria cgroup. Los OOM globales del kernel no coinciden.
    Si no se puede resolver el grupo efectivo, se conserva el correo (fail-open).
    """
    if not isinstance(alert_json, dict):
        return False

    rule = alert_json.get("rule", {})
    if not isinstance(rule, dict) or str(rule.get("id", "")) != "5108":
        return False

    if not _is_managed_cpanel_dns_agent(alert_json):
        return False

    full_log = alert_json.get("full_log", "")
    if not isinstance(full_log, str):
        return False

    return re.search(
        r"\bMemory cgroup out of memory:\s*Killed process\b",
        full_log,
        flags=re.IGNORECASE,
    ) is not None


def build_recipients(default_recipient, agent_groups):
    """
    Soporte OrangeBox siempre recibe el correo.
    Los destinatarios de cliente dependen del grupo y su switch.
    """
    recipients = []
    seen = set()

    def add_recipient(address):
        """Agrega una dirección válida una sola vez al conjunto de destinatarios."""
        address = str(address or "").strip()

        if not address:
            return

        key = address.lower()

        if key not in seen:
            seen.add(key)
            recipients.append(address)

    # Soporte OrangeBox es SIEMPRE destinatario.
    add_recipient(DEFAULT_ALERT_RECIPIENT)

    # Conservamos tambien el recipient entregado por Wazuh si difiere,
    # para no romper una configuracion externa existente.
    add_recipient(default_recipient)

    # Busca el perfil de cada grupo para agregar los destinatarios autorizados.
    for group in agent_groups:
        config = CLIENT_GROUPS.get(normalize_group_name(group))

        if not config or not config.get("enabled"):
            continue

        # Incorpora las direcciones configuradas para ese grupo sin repetir destinatarios.
        for address in config.get("emails", []):
            add_recipient(address)

    return recipients





def restore_vulnerability_event_details(alert_json):
    """Rehidrata los paquetes completos guardados fuera del JSONL de Logcollector."""
    if not isinstance(alert_json, dict):
        return alert_json

    data = alert_json.get("data", {})
    if not isinstance(data, dict) or data.get("event_type") != VULNERABILITY_EVENT_TYPE:
        return alert_json

    event_key = str(data.get("event_key") or "").strip()
    if not event_key:
        return alert_json

    filename = hashlib.sha256(event_key.encode("utf-8")).hexdigest() + ".json"
    detail_path = os.path.join(VULNERABILITY_DETAILS_DIR, filename)
    try:
        with open(detail_path, "r", encoding="utf-8") as stream:
            details = json.load(stream)
    except (OSError, ValueError) as exc:
        try:
            with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
                logf.write(
                    f"WARN vulnerability email: detalle auxiliar no disponible "
                    f"para {event_key}: {type(exc).__name__}: {exc}\\n"
                )
        except OSError:
            pass
        return alert_json

    if (
        not isinstance(details, dict)
        or details.get("event_type") != VULNERABILITY_EVENT_TYPE
        or str(details.get("event_key") or "") != event_key
        or not isinstance(details.get("affected_agents"), list)
        or not isinstance(details.get("vulnerability"), dict)
    ):
        try:
            with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
                logf.write(
                    f"WARN vulnerability email: detalle auxiliar inválido para {event_key}\\n"
                )
        except OSError:
            pass
        return alert_json

    restored = dict(alert_json)
    restored["data"] = details
    return restored

def send_aggregated_vulnerability_emails(alert_json, default_recipient):
    """Envía una copia global y copias filtradas por grupo para un único evento CVE."""
    alert_json = restore_vulnerability_event_details(alert_json)
    data = alert_json.get("data", {})
    vulnerability = data.get("vulnerability", {})
    raw_agents = data.get("affected_agents", [])
    if not isinstance(vulnerability, dict) or not isinstance(raw_agents, list):
        return

    cve = str(vulnerability.get("cve") or vulnerability.get("id") or "N/A")
    severity = str(vulnerability.get("severity") or "N/A").strip().title()
    description = str(vulnerability.get("description") or "Descripción no disponible en el inventario.")
    published_at = str(vulnerability.get("published_at") or "No informada por el inventario.")
    status = str(vulnerability.get("status") or "Active")

    agents = []
    seen_ids = set()
    # Convierte los agentes afectados a registros válidos y evita duplicar agent.id.
    for raw in raw_agents:
        if not isinstance(raw, dict):
            continue
        agent_id = str(raw.get("id") or "").strip()
        if not agent_id or agent_id in seen_ids:
            continue
        seen_ids.add(agent_id)
        groups = normalize_group_list(raw.get("groups", []))
        if not groups:
            groups = get_agent_groups_from_manager(agent_id)
        packages = raw.get("packages", [])
        if not isinstance(packages, list):
            packages = []
        agents.append({
            "id": agent_id,
            "name": str(raw.get("name") or agent_id),
            "ip": str(raw.get("ip") or get_agent_ip_from_manager(agent_id) or "IP no disponible"),
            "groups": groups,
            "packages": [p for p in packages if isinstance(p, dict)],
        })

    if not agents:
        try:
            with open("/var/ossec/logs/integrations.log", "a") as logf:
                logf.write(f"WARN vulnerability email: {cve} sin agentes afectados en el evento.\n")
        except OSError:
            pass
        return

    def unique_addresses(addresses):
        """Normaliza y deduplica direcciones de correo."""
        result = []
        seen = set()
        # Normaliza direcciones y elimina duplicados sin distinguir mayúsculas.
        for address in addresses:
            address = str(address or "").strip()
            if address and address.lower() not in seen:
                seen.add(address.lower())
                result.append(address)
        return result

    def mail_for_audience(addresses, subset, audience):
        """Construye y envía el correo para el subconjunto de agentes de una audiencia."""
        addresses = unique_addresses(addresses)
        if not addresses or not subset:
            return
        rows = []
        desktop_rows = []
        # Construye las filas HTML y texto con cada agente de la audiencia.
        for agent in subset:
            pkg_details = []
            desktop_pkg_details = []
            # Añade al detalle los paquetes informados para este agente y CVE.
            for package in agent["packages"]:
                name = esc(package.get("name") or "Paquete no informado")
                version = esc(package.get("version") or "Versión no informada")
                arch = esc(package.get("architecture") or "arquitectura no informada")
                condition = esc(package.get("condition") or "")
                detected_at = esc(package.get("detected_at") or "")
                desktop_extra = []
                if condition:
                    desktop_extra.append("Condición: " + condition)
                if detected_at:
                    desktop_extra.append("Detectado: " + detected_at)
                desktop_pkg_details.append(
                    "<div style='margin:3px 0;line-height:1.35;overflow-wrap:anywhere'>"
                    "<strong>" + name + "</strong> — " + version + " (" + arch + ")"
                    + (("<br><small style='font-size:11px'>" +
                        " · ".join(desktop_extra) + "</small>") if desktop_extra else "")
                    + "</div>"
                )
                pkg_details.append(
                    "<div style='margin:9px 0 0;padding:10px 12px;"
                    "border:1px solid #e2e8f0;border-radius:6px;background:#ffffff;"
                    "line-height:1.5;overflow-wrap:anywhere'>"
                    "<div style='font-weight:700;font-size:13px;line-height:1.45;"
                    "margin-bottom:7px;color:#0f172a;overflow-wrap:anywhere'>" + name + "</div>"
                    "<div style='margin:4px 0;font-size:12px;line-height:1.5'>"
                    "<strong style='color:#475569'>Versión:</strong> " + version + "</div>"
                    "<div style='margin:4px 0;font-size:12px;line-height:1.5'>"
                    "<strong style='color:#475569'>Arquitectura:</strong> " + arch + "</div>"
                    + (("<div style='margin:6px 0 0;font-size:12px;line-height:1.55;"
                        "overflow-wrap:anywhere'><strong style='color:#475569'>Condición:</strong> " +
                        condition + "</div>") if condition else "")
                    + (("<div style='margin:5px 0 0;font-size:11px;line-height:1.5;"
                        "color:#64748b;overflow-wrap:anywhere'><strong>Detectado:</strong> " +
                        detected_at + "</div>") if detected_at else "")
                    + "</div>"
                )
            if not pkg_details:
                pkg_details = ["Paquete no informado"]
            if not desktop_pkg_details:
                desktop_pkg_details = ["Paquete no informado"]
            groups_text = ", ".join(agent["groups"]) or "Sin grupo identificado"
            desktop_rows.append(
                "<tr>"
                "<td style='padding:9px;border-bottom:1px solid #e2e8f0;vertical-align:top;"
                "overflow-wrap:anywhere'>" + esc(agent["name"]) + "<br><small>ID " +
                esc(agent["id"]) + "</small></td>"
                "<td style='padding:9px;border-bottom:1px solid #e2e8f0;vertical-align:top;"
                "overflow-wrap:anywhere'>" + esc(agent["ip"]) + "</td>"
                "<td style='padding:9px;border-bottom:1px solid #e2e8f0;vertical-align:top;"
                "overflow-wrap:anywhere'>" + esc(groups_text) + "</td>"
                "<td style='padding:9px;border-bottom:1px solid #e2e8f0;vertical-align:top;"
                "font-size:12px;overflow-wrap:anywhere'>" + "".join(desktop_pkg_details) + "</td>"
                "</tr>"
            )
            rows.append(
                "<tr><td style='padding:12px 10px;border-bottom:1px solid #dbe3ec;"
                "vertical-align:top;overflow-wrap:anywhere'>"
                "<div style='padding:14px 14px;background:#f8fafc;border:1px solid #dbe3ec;"
                "border-radius:8px;overflow-wrap:anywhere'>"
                "<div style='margin:0 0 12px;padding:0 0 9px;border-bottom:1px solid #dbe3ec;"
                "font-size:13px;line-height:1.5;overflow-wrap:anywhere'>"
                "<strong style='display:inline-block;width:150px;max-width:40%;box-sizing:border-box;"
                "vertical-align:top;padding-right:10px;color:#475569'>Servidor:</strong>"
                "<span style='display:inline-block;width:58%;vertical-align:top;font-weight:700;"
                "overflow-wrap:anywhere'>" + esc(agent["name"]) +
                "<br><small style='font-weight:400;color:#64748b'>ID " + esc(agent["id"]) + "</small></span></div>"
                "<div style='margin:9px 0;font-size:13px;line-height:1.6;overflow-wrap:anywhere'>"
                "<strong style='display:inline-block;width:150px;max-width:40%;box-sizing:border-box;"
                "vertical-align:top;padding-right:10px;color:#475569'>IP:</strong>"
                "<span style='display:inline-block;width:58%;vertical-align:top;overflow-wrap:anywhere'>" +
                esc(agent["ip"]) + "</span></div>"
                "<div style='margin:9px 0 13px;font-size:13px;line-height:1.6;overflow-wrap:anywhere'>"
                "<strong style='display:inline-block;width:150px;max-width:40%;box-sizing:border-box;"
                "vertical-align:top;padding-right:10px;color:#475569'>Grupo:</strong>"
                "<span style='display:inline-block;width:58%;vertical-align:top;overflow-wrap:anywhere'>" +
                esc(groups_text) + "</span></div>"
                "<div style='margin-top:14px;padding-top:12px;border-top:1px solid #dbe3ec'>"
                "<div style='font-size:13px;line-height:1.5;font-weight:700;color:#334155;"
                "margin-bottom:8px'>Paquetes y versiones</div>"
                "<div style='overflow-wrap:anywhere'>" +
                "".join(pkg_details) +
                "</div></div></div></td></tr>"
            )

        severity_color = {
            "CRITICAL": "#dc2626",
            "HIGH": "#ea580c",
            "MEDIUM": "#ca8a04",
        }.get(severity.upper(), "#475569")
        html_body = (
            "<!doctype html><html><head><meta charset='UTF-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1.0'>"
            "<style type='text/css'>"
            ".ob-cve-desktop-table{display:none!important}"
            ".ob-cve-mobile-cards{display:table!important}"
            "@media screen and (min-width:600px){"
            ".ob-cve-desktop-table{display:table!important}"
            ".ob-cve-mobile-cards{display:none!important}"
            "}"
            "</style></head>"
            "<body style='margin:0;padding:12px;background:#f1f5f9;font-family:Arial,sans-serif;color:#0f172a'>"
            "<div style='max-width:1000px;margin:auto;background:#fff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden'>"
            "<div style='padding:22px;background:#1e293b;color:#fff;text-align:center'>"
            "<img src='https://www.orangebox.cl/obox/img/logo-dark.png' "
            "alt='OrangeBox' border='0' width='220' "
            "style='display:block;width:220px;max-width:75%;height:auto;margin:0 auto 12px'>"
            "<div style='font-size:20px;font-weight:700'>OrangeBox · Alerta de vulnerabilidad</div>"
            "<div style='margin-top:12px;display:inline-block;background:" + severity_color +
            ";padding:6px 12px;border-radius:6px;font-weight:700'>" + esc(severity.upper()) +
            "</div><h2 style='margin:14px 0 4px'>" + esc(cve) + "</h2>"
            "<div>" + str(len(subset)) + " servidores afectados" +
            (" · " + esc(audience) if audience else "") + "</div></div>"
            "<div style='padding:12px 16px'><table role='presentation' style='width:100%;max-width:100%;border-collapse:collapse;margin-bottom:18px'>"
            "<tr><td style='padding:8px 0;border-bottom:1px solid #e2e8f0;font-size:13px;line-height:1.45;overflow-wrap:anywhere'>"
            "<strong style='display:inline-block;width:150px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:10px;color:#475569'>Estado:</strong>"
            "<span style='display:inline-block;width:58%;vertical-align:top;overflow-wrap:anywhere'>" +
            esc(status) + "</span></td></tr>"
            "<tr><td style='padding:8px 0;border-bottom:1px solid #e2e8f0;font-size:13px;line-height:1.45;overflow-wrap:anywhere'>"
            "<strong style='display:inline-block;width:150px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:10px;color:#475569'>Publicación CVE:</strong>"
            "<span style='display:inline-block;width:58%;vertical-align:top;overflow-wrap:anywhere'>" +
            esc(published_at) + "</span></td></tr>"
            "<tr><td style='padding:8px 0;border-bottom:1px solid #e2e8f0;font-size:13px;line-height:1.45;overflow-wrap:anywhere'>"
            "<strong style='display:inline-block;width:150px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:10px;color:#475569'>Descripción:</strong>"
            "<span style='display:inline-block;width:58%;vertical-align:top;overflow-wrap:anywhere'>" +
            esc(description) + "</span></td></tr></table>"
            "<h3 style='margin:18px 0 8px'>Servidores y paquetes afectados (" + str(len(subset)) + ")</h3>"
            "<table class='ob-cve-desktop-table' role='presentation' style='display:none;width:100%;max-width:100%;"
            "table-layout:fixed;border-collapse:collapse;font-size:13px'><thead><tr style='background:#e2e8f0;text-align:left'>"
            "<th style='padding:9px;width:26%'>Servidor</th><th style='padding:9px;width:15%'>IP</th>"
            "<th style='padding:9px;width:18%'>Grupo</th><th style='padding:9px;width:41%'>Paquete / versión</th>"
            "</tr></thead><tbody>" + "".join(desktop_rows) + "</tbody></table>"
            "<table class='ob-cve-mobile-cards' role='presentation' style='display:table;width:100%;max-width:100%;"
            "border-collapse:collapse;font-size:13px'><tbody>" +
            "".join(rows) +
            "</tbody></table></div><div style='padding:14px 20px;background:#f8fafc;color:#64748b;font-size:12px'>"
            "Mensaje automatizado de OrangeBox SOC &amp; CyberSecurity · Wazuh SIEM</div></div></body></html>"
        )
        message = MIMEMultipart("alternative")
        message["Subject"] = (
            f"[VULNERABILIDAD {severity.upper()}] {cve} - {len(subset)} servidores afectados"
            + (f" ({audience})" if audience else "")
        )
        message["From"] = "Wazuh SOC <wazuh@example.com>"
        message["To"] = ", ".join(addresses)
        message.attach(MIMEText(html_body, "html", "utf-8"))
        try:
            result = subprocess.run(
                ["/usr/sbin/sendmail", "-t", "-i"],
                input=message.as_string(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
                check=False,
            )
            if result.returncode != 0:
                detail = result.stderr.strip() or result.stdout.strip() or f"sendmail exit={result.returncode}"
                with open("/var/ossec/logs/integrations.log", "a") as logf:
                    logf.write(f"ERROR vulnerability email {cve} {audience}: {detail}\n")
        except Exception as exc:
            try:
                with open("/var/ossec/logs/integrations.log", "a") as logf:
                    logf.write(f"ERROR vulnerability email {cve} {audience}: {type(exc).__name__}: {exc}\n")
            except OSError:
                pass

    # OrangeBox recibe siempre el conjunto completo de agentes.
    global_recipients = unique_addresses([DEFAULT_ALERT_RECIPIENT, default_recipient])
    mail_for_audience(global_recipients, agents, "OrangeBox - Todos los afectados")

    # Cada contacto recibe solamente los agentes que pertenecen a su grupo.
    for group_name, config in CLIENT_GROUPS.items():
        if not config.get("enabled"):
            continue
        subset = [
            agent for agent in agents
            if normalize_group_name(group_name) in agent["groups"]
        ]
        if subset:
            mail_for_audience(config.get("emails", []), subset, group_name)




# ============================================================
# DEDUPLICACION SSH
# ============================================================

# !!! LOCKED - CONTRATO DE PRODUCCION !!!
#
# NO MODIFICAR LA LOGICA DE ESTA SECCION SIN UNA PETICION EXPLICITA
# DEL USUARIO Y PRUEBAS DE REGRESION COMPLETAS.
#
# Politica bloqueada:
#   - SSH exitoso: maximo 1 correo por AGENTE + IP DE ORIGEN + DIA.
#   - La misma IP puede generar una alerta diaria independiente
#     en cada agente.
#   - 5715 y 10001 comparten la misma deduplicacion dentro de cada
#     agente + IP + dia.
#   - La deduplicacion debe ser atomica para conexiones simultaneas.
#   - No cambiar a deduplicacion global por IP.
#
# !!! FIN CONTRATO LOCKED !!!
#
def extract_ssh_source_ip(full_log):
    """
    Extrae la IP origen directamente del log SSH cuando journald
    no entrega data.srcip al decoder.

    Ejemplo esperado:
        Accepted password for root from 192.0.2.22 port 60943 ssh2

    Esta ruta de respaldo es necesaria porque algunos eventos
    provenientes de journald llegan al integrador sin srcip aunque
    la IP exista claramente en full_log.
    """

    if not full_log:
        return ""

    import re

    match = re.search(
        r"Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?)"
        r"\s+for\s+\S+\s+from\s+(\S+)\s+port\s+\d+",
        str(full_log)
    )

    if not match:
        return ""

    return match.group(1)


def ssh_already_notified(agent_id, srcip, event_timestamp, ssh_identity="", full_log=""):
    """
    Deduplicacion SSH por marcadores atomicos.

    Politica OrangeBox:
        - maximo un correo SSH por agente + IP origen + dia;
        - 5715 y 10001 comparten el mismo estado;
        - si journald no entrega data.srcip, el caller intenta
          recuperar la IP desde full_log;
        - SU y SUDO no pasan por esta funcion.

    Se utilizan archivos marcador creados con O_CREAT|O_EXCL para que
    dos ejecuciones simultaneas del Integrator no puedan ganar ambas
    la carrera del "primer correo".

    El JSON historico ssh_notifications.json se conserva como fuente
    de compatibilidad para no perder el estado acumulado por versiones
    anteriores del integrador.
    """

    event_timestamp = str(event_timestamp)
    event_timestamp_second = event_timestamp[:19]
    event_date = event_timestamp[:10]

    if len(event_date) != 10:
        return False

    if not srcip and not ssh_identity and not full_log:
        return False

    try:
        marker_dir = os.path.join(STATE_DIR, "ssh_seen")
        os.makedirs(marker_dir, mode=0o750, exist_ok=True)

        def marker_path(kind, value):
            """Genera la ruta persistente del marcador de deduplicación para un evento."""
            material = f"{agent_id}|{kind}|{value}|{event_date}"
            digest = hashlib.sha256(
                material.encode("utf-8", errors="replace")
            ).hexdigest()

            return os.path.join(
                marker_dir,
                f"{agent_id}-{event_date}-{kind}-{digest}.seen"
            )

        def marker_exists_or_create(path, metadata):
            """
            Devuelve True si el marcador ya existia.
            Devuelve False y lo crea de forma atomica si es nuevo.
            """
            try:
                fd = os.open(
                    path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600
                )
            except FileExistsError:
                return True

            try:
                with os.fdopen(fd, "w") as marker:
                    json.dump(metadata, marker)
                    marker.flush()
                    os.fsync(marker.fileno())
                return False
            except Exception:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                raise

        # ----------------------------------------------------
        # Estado legacy
        # ----------------------------------------------------
        #
        # Si una IP ya genero correo con una version anterior,
        # respetamos ese estado y no volvemos a notificar.
        #
        legacy_seen = set()

        if os.path.exists(SSH_STATE_FILE):
            try:
                with open(SSH_STATE_FILE, "r") as state_file:
                    legacy_state = json.load(state_file)

                if isinstance(legacy_state, dict):
                    legacy_seen = set(legacy_state.keys())

            except (OSError, json.JSONDecodeError, ValueError):
                # El JSON legacy no debe impedir el funcionamiento
                # del mecanismo atomico actual.
                legacy_seen = set()

        ip_key = (
            f"{agent_id}|ip|{srcip}|{event_date}"
            if srcip else ""
        )

        legacy_ip_key = (
            f"{agent_id}|{srcip}|{event_date}"
            if srcip else ""
        )

        # Compatibilidad transitoria con el cambio incorrecto que
        # genero marcadores globales por IP durante esta fecha.
        # Solo se respeta un marcador global si pertenece al mismo
        # agente + IP + dia; otro agente debe conservar su propia
        # primera alerta diaria.
        global_marker_seen = False
        if srcip:
            broken_material = f"ip|{srcip}|{event_date}"
            broken_digest = hashlib.sha256(
                broken_material.encode("utf-8", errors="replace")
            ).hexdigest()
            broken_marker = os.path.join(
                marker_dir,
                f"ssh-{event_date}-ip-{broken_digest}.seen"
            )
            if os.path.exists(broken_marker):
                try:
                    with open(broken_marker, "r") as marker_file:
                        marker_data = json.load(marker_file)
                    global_marker_seen = (
                        isinstance(marker_data, dict)
                        and str(marker_data.get("agent_id", "")) == str(agent_id)
                        and str(marker_data.get("srcip", "")) == str(srcip)
                        and str(marker_data.get("date", "")) == event_date
                    )
                except (OSError, json.JSONDecodeError, ValueError):
                    global_marker_seen = False

        # ----------------------------------------------------
        # 1. Una notificacion diaria por agente + IP de origen.
        # ----------------------------------------------------
        #
        # Esta es la politica principal. Es la que debe resolver
        # exactamente el caso:
        #
        #   Accepted password ... from 192.0.2.22
        #
        # cinco veces durante el dia en el mismo agente -> un solo correo.
        #
        if srcip:
            if ip_key in legacy_seen or legacy_ip_key in legacy_seen or global_marker_seen:
                return True

            if marker_exists_or_create(
                marker_path("ip", srcip),
                {
                    "agent_id": agent_id,
                    "srcip": srcip,
                    "date": event_date,
                    "timestamp": event_timestamp,
                    "event": "ssh-login",
                },
            ):
                return True

        # ----------------------------------------------------
        # 2. Fingerprint/identidad cuando NO tenemos IP.
        # ----------------------------------------------------
        #
        # Solo se utiliza si el decoder no aporto srcip y el evento
        # dispone de una identidad secundaria confiable.
        #
        if not srcip and ssh_identity:
            identity_key = (
                f"{agent_id}|identity|{ssh_identity}|{event_date}"
            )

            if identity_key in legacy_seen:
                return True

            if marker_exists_or_create(
                marker_path("identity", ssh_identity),
                {
                    "agent_id": agent_id,
                    "identity": ssh_identity,
                    "date": event_date,
                    "timestamp": event_timestamp,
                    "event": "ssh-login",
                },
            ):
                return True

        # ----------------------------------------------------
        # 3. Duplicado exacto del mismo evento.
        # ----------------------------------------------------
        #
        # Esto cubre dos invocaciones del Integrator para exactamente
        # el mismo log, aunque el alert.id de Wazuh sea diferente.
        #
        if full_log:
            exact_material = (
                f"{agent_id}|{event_timestamp_second}|{full_log}"
            )

            exact_hash = hashlib.sha256(
                exact_material.encode("utf-8", errors="replace")
            ).hexdigest()

            if marker_exists_or_create(
                marker_path("event", exact_hash),
                {
                    "agent_id": agent_id,
                    "date": event_date,
                    "timestamp": event_timestamp,
                    "event_hash": exact_hash,
                    "event": "ssh-login",
                },
            ):
                return True

        # Limpieza simple de marcadores antiguos. Se conserva una
        # ventana de 7 dias para no permitir crecimiento indefinido.
        cutoff = time.time() - (7 * 86400)

        try:
            # Retira solo los marcadores SSH cuya fecha supera la ventana de siete días.
            for name in os.listdir(marker_dir):
                path = os.path.join(marker_dir, name)

                try:
                    if os.path.isfile(path) and os.path.getmtime(path) < cutoff:
                        os.unlink(path)
                except (OSError, FileNotFoundError):
                    pass
        except OSError:
            pass

        return False

    except Exception as exc:
        # Fail-open: un fallo de deduplicacion no debe bloquear una
        # alerta de seguridad. Registramos el error para diagnostico.
        try:
            with open(
                "/var/ossec/logs/integrations.log",
                "a"
            ) as logf:
                logf.write(
                    "ERROR custom-orangebox-email SSH dedup: "
                    f"{type(exc).__name__}: {exc}\n"
                )
        except Exception:
            pass

        return False


# ============================================================
# BUFFER AGRUPADO
# ============================================================

def append_event_to_buffer(buffer_path, current_event,
                           agent_name, agent_ip, agent_id,
                           rule_id, description, location,
                           groups, rule_level):
    """
    Agrega un evento a un buffer existente utilizando bloqueo
    exclusivo para evitar corrupcion cuando llegan eventos
    simultaneos.
    """

    with open(buffer_path, "r+") as f:

        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

        try:
            data = json.load(f)

        except (json.JSONDecodeError, ValueError):

            # Si el buffer esta corrupto, reconstruimos el buffer
            # usando el evento actual.
            data = {
                "first_seen": time.time(),
                "agent_groups": agent_groups,
                "recipients": recipients,
                "agent_name": agent_name,
                "agent_ip": agent_ip,
                "agent_id": agent_id,
                "rule_id": rule_id,
                "description": description,
                "location": location,
                "groups": groups,
                "max_level": rule_level,
                "events": []
            }

        data.setdefault("events", [])

        # ----------------------------------------------------
        # EVITAR DUPLICADOS
        # ----------------------------------------------------
        #
        # Cada alerta de Wazuh tiene un ID unico.
        # Si la misma alerta vuelve a ser procesada por la
        # integracion, no la agregamos nuevamente.
        #
        # No usamos file_path porque el mismo archivo puede
        # generar eventos legitimos diferentes.
        # ----------------------------------------------------

        current_alert_id = current_event.get("alert_id", "")

        if current_alert_id:

            already_exists = any(
                str(event.get("alert_id", "")) == current_alert_id
                # Compara los eventos agrupados para no volver a incluir el mismo ID de alerta en el buffer.
                for event in data["events"]
            )

            if already_exists:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                return

        data["events"].append(current_event)

        if rule_level > safe_int(data.get("max_level", 0)):
            data["max_level"] = rule_level

        f.seek(0)
        json.dump(data, f, indent=2)
        f.truncate()

        f.flush()
        os.fsync(f.fileno())

        fcntl.flock(f.fileno(), fcntl.LOCK_UN)


# ============================================================
# CREACION ATOMICA DEL BUFFER
# ============================================================

def create_first_buffer(buffer_path, buffer_data):
    """
    Intenta convertirse en el proceso propietario del buffer.

    O_CREAT | O_EXCL garantiza que solamente UN proceso puede
    crear el archivo.

    Esto elimina el problema anterior donde 25 alertas
    simultaneas podian generar 25 procesos que creian ser
    el primer proceso y terminaban enviando 25 correos.
    """

    fd = os.open(
        buffer_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    try:

        with os.fdopen(fd, "w") as f:
            json.dump(buffer_data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())

    except Exception:

        try:
            os.unlink(buffer_path)
        except FileNotFoundError:
            pass

        raise


# ============================================================
# LECTURA DE ARGUMENTOS WAZUH
# ============================================================

if len(sys.argv) < 4:

    with open(
        "/var/ossec/logs/integrations.log",
        "a"
    ) as logf:

        logf.write(
            "ERROR custom-orangebox-email: "
            "argumentos insuficientes.\n"
        )

    sys.exit(1)


alert_file = sys.argv[1]
recipient = sys.argv[3]


# ============================================================
# CARGAR ALERTA
# ============================================================

try:

    with open(alert_file, "r") as f:
        alert_json = json.load(f)

except Exception as e:

    with open(
        "/var/ossec/logs/integrations.log",
        "a"
    ) as logf:

        logf.write(
            "ERROR custom-orangebox-email leyendo alerta: "
            f"{str(e)}\n"
        )

    sys.exit(1)


# Los eventos consolidados de vulnerabilidad tienen su propio envío:
# un correo global completo y una copia filtrada por cada grupo habilitado.
_early_data = alert_json.get("data", {})
if isinstance(_early_data, dict) and _early_data.get("event_type") == VULNERABILITY_EVENT_TYPE:
    _early_agents = _early_data.get("affected_agents")
    if isinstance(_early_agents, list):
        send_aggregated_vulnerability_emails(alert_json, recipient)
        sys.exit(0)


# ============================================================
# DATOS PRINCIPALES
# ============================================================

rule_id = str(
    alert_json.get("rule", {}).get("id", "N/A")
)

rule_level = safe_int(
    alert_json.get("rule", {}).get("level", 0)
)

# OOM de memoria cgroup en agentes cPanel/DNS: omitir solo el correo.
# La regla 5108 y los OOM globales del kernel siguen siendo alertables.
if _is_expected_managed_cgroup_oom(alert_json):
    _log_expected_managed_cgroup_oom_and_exit(alert_json)

# Excepcion global para cambios aislados de la entrada dinamica Google Hostname
# y para las reescrituras semanticas conocidas de /etc/hosts.
# La funcion valida la ruta, la regla y el contenido; no depende del grupo DNS.
if _is_expected_google_hosts_rewrite(alert_json):
    _log_expected_fim_and_exit(
        alert_json,
        "expected Google Cloud /etc/hosts managed hostname entry change",
    )

# Comparacion semantica global de reescrituras Google Cloud en /etc/hosts.
# No depende de letras del diff, rangos de linea, orden ni formato de espacios.
if _is_google_hosts_semantic_noop(alert_json):
    _log_expected_fim_and_exit(
        alert_json,
        "Google Cloud /etc/hosts rewrite without semantic mapping changes",
    )

# Reescritura atomica de /etc/hosts sin diff utilizable. La validacion no
# depende del hostname, IP ni grupo: aplica a cualquier agente que cumpla
# exactamente los criterios FIM del helper.
if _is_expected_google_hosts_atomic_rewrite_without_diff(alert_json):
    _log_expected_fim_and_exit(
        alert_json,
        "Google Cloud /etc/hosts no-diff atomic rewrite (email suppressed; Wazuh alert retained)",
    )

# La recreacion de google_sudoers es una excepcion global basada en el
# contenido final conocido; no depende de hostname, IP ni grupo del agente.
if _is_expected_google_sudoers_recreation(alert_json):
    _sudoers_size_after = str(
        alert_json.get("syscheck", {}).get("size_after", "")
    ).strip()
    _sudoers_state = (
        "transient empty-file state"
        if _sudoers_size_after == "0"
        else "canonical policy restoration"
    )
    _log_expected_fim_and_exit(
        alert_json,
        f"expected Google Cloud Guest Agent google_sudoers {_sudoers_state}",
    )

# Excepcion global FIM: eliminacion de unidades systemd .service.
# No depende del agente, grupo o modo FIM; la alerta 10044 permanece en Wazuh.
if _is_expected_systemd_service_unit_deletion(alert_json):
    _log_expected_fim_and_exit(
        alert_json,
        "systemd .service unit deletion (mail suppressed; Wazuh alert retained)",
    )

# Excepcion global para lockfiles transitorios de SSHD bajo /etc/pam.d.
# Se aplica a cualquier agente y modo FIM; solo al borrado de sshd.lock*.
if _is_expected_sshd_pam_lock_cleanup(alert_json):
    _log_expected_fim_and_exit(
        alert_json,
        "temporary SSHD PAM lockfile deletion (mail suppressed; Wazuh alert retained)",
    )

# Las restantes excepciones FIM operacionales siguen limitadas a agentes
# administrados por CLIENTE_03 (grupos efectivos cpanel o DNS).
_managed_cpanel_dns_fim_scope = (
    rule_id in {"10034", "10035", "10036", "10037", "10043", "10044", "10045"}
    and _is_managed_cpanel_dns_agent(alert_json)
)
if _managed_cpanel_dns_fim_scope:
    # Insercion aislada de la identidad Google Hostname del propio agente.
    if _is_expected_google_hosts_hostname_addition(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected Google Cloud hostname entry added by root sed")

    # JetApps reprograma su cron automatico conservando intacto el comando.
    if _is_expected_jetapps_cron_reschedule(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected JetApps automatic update cron reschedule")

    # Tareas rutinarias de Imunify360 y CloudLinux/Xray.
    if _is_expected_imunify360_cron_update(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected Imunify360 watchdog cron splay update")

    if _is_expected_imunify_agent_proxy_symlink_cleanup(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected scheduled Imunify agent proxy wants-link cleanup")

    if _is_expected_imunify_cron_cleanup(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected Imunify360 WAF/WebShield cron cleanup")

    if _is_expected_cloudlinux_xray_cron_reschedule(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected CloudLinux Xray advice cron reschedule")

    if _is_expected_imunify_csf_allow_temp_churn(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected Imunify360 CSF allow staging-file update")

    if _is_expected_imunify_csf_pignore_newline(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected Imunify360 CSF pignore trailing newline update")

    if _is_expected_csf_allow_reorder(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected CSF allow entry reorder without content change")

    # La migracion conocida de Imunify360 a nice/ionice se mantiene visible
    # en Wazuh, pero no genera correo. La validacion exige el diff completo.
    if _is_expected_imunify_manual_handler_update(alert_json):
        _agent = alert_json.get("agent", {})
        try:
            with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
                logf.write(
                    "INFO custom-orangebox-email: expected Imunify360 "
                    "/etc/cron.d/imunify-manual-handler update; "
                    "mail suppressed, Wazuh alert retained "
                    f"agent={_agent.get('name', 'unknown')}\n"
                )
        except OSError:
            pass
        sys.exit(0)

# Politica especial para la VM cpanel01.example.invalid, administrada por un tercero.
# Se reduce correo solo para Google Guest Agent sincronizando authorized_keys
# y comandos de operator enumerados abajo. Alertas y telemetria siguen en Wazuh.
# No se filtran exitos de SSH (10001), cambios de claves por otros procesos
# ni operaciones sudo fuera de la allowlist.
if _is_expected_cpanel_guest_authorized_keys_sync(alert_json):
    _log_expected_fim_and_exit(alert_json, "expected Google Guest Agent authorized_keys sync on cpanel01.example.invalid")

_cpanel_guest_sudo_operation = _get_expected_cpanel_guest_sudo_operation(alert_json)
if _cpanel_guest_sudo_operation:
    _log_expected_cpanel_guest_sudo_and_exit(alert_json, _cpanel_guest_sudo_operation)

if _managed_cpanel_dns_fim_scope:
    # Excepciones adicionales para tareas automatizadas de cPanel.
    # Todas afectan solamente el correo; Wazuh conserva los eventos FIM originales.
    if _is_expected_cpanel_analytics_cron_churn(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected cPanel Analytics cron reschedule")

    if _is_expected_cpanel_analytics_lock_cleanup(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected cPanel Analytics lockfile cleanup")

    if _is_expected_cpanel_comet_runtime_churn(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected cPanel Comet cron/systemd runtime churn")

    if _is_expected_socialbee_timer_cleanup(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected cPanel SocialBee initialization timer cleanup")

    # cPanel Analytics y los timers de plugins también operan en realtime sin Who-Data.
    # Las funciones solo aceptan el diff/path exacto esperado.


    # Una unica alta de IP en csf.allow realizada desde WHM por el plugin CSF.
    # Se conserva la alerta FIM; solo se omite el correo de esta operacion exacta.
    # cPanel retira temporales de /etc/pam.d/exim con sufijo hexadecimal.
    # La regla 10043 y el modo realtime mantienen la excepción acotada al borrado
    # del temporal; el archivo PAM efectivo /etc/pam.d/exim sigue protegido.
    if _is_expected_cpanel_exim_pam_temp_cleanup(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected cPanel Exim PAM temporary-file cleanup")

    # Reescritura exacta de las tablas SMTP Restrictions de cPanel en nftables.conf.
    if _is_expected_cpanel_nftables_smtp_restrictions_update(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected cPanel SMTP restrictions nftables rewrite")

    # Compatibilidad para el unico evento legacy donde FIM solo entrego
    # un cambio de newline; exige la transicion completa de hashes y Who-Data.
    if _is_expected_ns1_cpanel_nftables_smtp_cycle_update(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected legacy cPanel SMTP restrictions nftables cycle")

    if _is_expected_csf_manual_allow_whostmgr_update(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected manual CSF allow from WHM")

    # Actualizacion automatizada y acotada de la unidad systemd de BitNinja.
    # Solo suprime el correo para el evento Who-Data exacto documentado; Wazuh
    # conserva la alerta 10034 y cualquier otra modificacion sigue notificandose.
    if _is_expected_bitninja_systemd_update_webserver02(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected BitNinja 2026 unit update on webserver02.example.invalid")

    # dpkg limpia los archivos temporales .dpkg-new/.dpkg-tmp al finalizar la
    # actualización de BitNinja. Solo se suprimen los cuatro paths y la cadena
    # Who-Data exactos del agente; las eliminaciones reales siguen notificándose.
    if _is_expected_bitninja_dpkg_systemd_temp_cleanup(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected BitNinja dpkg systemd temporary-file cleanup")

    if _is_expected_bitninja_systemd_update(alert_json):
        _log_expected_fim_and_exit(alert_json, "expected BitNinja systemd unit update")

if _is_expected_inventory_fwupd_refresh_discovery(alert_json):
    _log_expected_inventory_and_exit(
        alert_json,
        "expected pre-existing locked fwupd-refresh service account first seen by syscollector",
    )

description = alert_json.get(
    "rule", {}
).get(
    "description",
    "Sin descripcion"
)

event_data = alert_json.get("data", {})
if not isinstance(event_data, dict):
    event_data = {}

vulnerability_event = event_data.get("event_type") == VULNERABILITY_EVENT_TYPE
vulnerability_data = event_data.get("vulnerability", {})
if not isinstance(vulnerability_data, dict):
    vulnerability_data = {}

affected_agent = event_data.get("affected_agent", {})
if not isinstance(affected_agent, dict):
    affected_agent = {}

display_agent = alert_json.get("agent", {})
if not isinstance(display_agent, dict):
    display_agent = {}
if vulnerability_event:
    display_agent = affected_agent

if vulnerability_event:
    # En eventos sintéticos, usar el endpoint real para buffer y destinatarios.
    agent_id = str(display_agent.get("id") or "000")
    agent_name = str(display_agent.get("name") or "Wazuh Manager")
    agent_ip = str(display_agent.get("ip") or "N/A")
else:
    # Mantener exactamente los valores por defecto de las alertas normales.
    agent_id = str(display_agent.get("id", "000"))
    agent_name = display_agent.get("name", "Wazuh Manager")
    agent_ip = display_agent.get("ip", "Local")

vulnerability_cve = str(
    vulnerability_data.get("cve") or vulnerability_data.get("id") or "N/A"
)
vulnerability_severity = str(
    vulnerability_data.get("severity") or "N/A"
).strip().title()

location = alert_json.get(
    "location",
    "N/A"
)

timestamp = alert_json.get(
    "timestamp",
    "N/A"
)

full_log = alert_json.get(
    "full_log",
    "No log fragment attached."
)

if vulnerability_event:
    vulnerability_status = str(vulnerability_data.get("status") or "Active")
    description = (
        f"Vulnerabilidad {vulnerability_severity}: {vulnerability_cve} "
        f"detectada en {agent_name}"
    )
    location = "wazuh-states-vulnerabilities-*"
    full_log = (
        "[ORANGEBOX VULNERABILITY ALERT]\n"
        f"CVE: {vulnerability_cve}\n"
        f"Severidad: {vulnerability_severity}\n"
        f"Estado: {vulnerability_status}\n"
        f"Agente afectado: {agent_name} ({agent_id})\n"
        f"IP del agente: {agent_ip}"
    )

# Vulnerability Detection genera eventos estructurados sin log crudo.
# En ese caso construimos un resumen tecnico para que el correo no
# muestre un "No log fragment attached." vacio.
if not full_log or full_log == "No log fragment attached.":
    vulnerability = alert_json.get("data", {}).get("vulnerability", {})

    if isinstance(vulnerability, dict) and vulnerability:
        package = vulnerability.get("package", {})
        if not isinstance(package, dict):
            package = {}

        scanner = vulnerability.get("scanner", {})
        if not isinstance(scanner, dict):
            scanner = {}

        cve = vulnerability.get(
            "cve",
            vulnerability.get("id", "N/A")
        )

        severity = vulnerability.get("severity", "N/A")
        status = vulnerability.get("status", "N/A")
        package_name = package.get("name", "N/A")
        package_version = package.get("version", "N/A")
        package_arch = package.get("architecture", "N/A")
        condition = (
            package.get("condition")
            or scanner.get("condition")
            or "N/A"
        )
        vuln_description = vulnerability.get(
            "description",
            "N/A"
        )

        full_log = (
            "[VULNERABILITY DETECTION]\n"
            f"CVE: {cve}\n"
            f"Severidad: {severity}\n"
            f"Estado: {status}\n"
            f"Paquete: {package_name}\n"
            f"Version: {package_version}\n"
            f"Arquitectura: {package_arch}\n"
            f"Condicion: {condition}\n"
            f"Descripcion: {vuln_description}"
        )

rule_groups = alert_json.get("rule", {}).get("groups", [])
if not isinstance(rule_groups, list):
    rule_groups = []

groups = ", ".join(
    str(group)
    # Revisa los grupos de la regla y busca cuáles identifican un perfil operativo del agente.
    for group in rule_groups
)

# Detecta la política efectiva de firewall-drop usando la semántica Wazuh:
# rules_id, rules_group y level son selectores alternativos (OR).
OSSEC_CONF = "/var/ossec/etc/ossec.conf"

firewall_drop_policy = firewall_drop_policy_for_alert(
    rule_id,
    rule_level,
    rule_groups,
    OSSEC_CONF,
)
firewall_drop_configured = firewall_drop_policy.get("status") == "configured"
firewall_drop_unknown = firewall_drop_policy.get("status") == "unknown"
firewall_drop_timeout = firewall_drop_policy.get("timeout_seconds")

if firewall_drop_unknown:
    try:
        with open("/var/ossec/logs/integrations.log", "a", encoding="utf-8") as logf:
            logf.write(
                "WARN custom-orangebox-email: Active Response no verificable "
                f"para regla {rule_id}: {firewall_drop_policy.get('error', 'error desconocido')}\\n"
            )
    except OSError:
        pass

normalized_rule_groups = {
    normalize_group_name(group)
    # Revisa los grupos de la regla y busca cuáles identifican un perfil operativo del agente.
    for group in rule_groups
}
send_immediately = (
    rule_id in IMMEDIATE_RULES
    or IMMEDIATE_RULE_GROUP in normalized_rule_groups
)


event_data = alert_json.get("data", {})
if not isinstance(event_data, dict):
    event_data = {}

win_data = event_data.get("win", {})
if not isinstance(win_data, dict):
    win_data = {}
win_event_data = win_data.get("eventdata", {})
if not isinstance(win_event_data, dict):
    win_event_data = {}

source_ip = (
    event_data.get("srcip", "")
    or event_data.get("src_ip", "")
    or event_data.get("ip_address", "")
    or win_event_data.get("ipAddress", "")
)
if not source_ip:
    import re
    source_match = re.search(
        r'^\S+\s+((?:\d{1,3}\.){3}\d{1,3})\s+-\s+-\s+\[',
        str(full_log),
    )
    if source_match:
        source_ip = source_match.group(1)

# Solo mostramos el estado firewall-drop si existe una política,
# la configuración no se puede verificar o el evento crítico requiere
# revisión de contención. Un login SSH exitoso no se etiqueta como ataque
# por el simple hecho de contener una IP de origen.
is_blocked_alert = should_render_firewall_drop_status(
    rule_id,
    rule_level,
    source_ip,
    firewall_drop_policy.get("status"),
)

# rule.groups pertenece a la REGLA. El routing usa grupos del AGENTE.
agent_groups = extract_agent_groups(alert_json)
if vulnerability_event:
    groups = ", ".join(agent_groups) or "Sin grupo de cliente asignado"
recipients = build_recipients(recipient, agent_groups)

# Identidad secundaria del login SSH.
# journald puede generar eventos derivados sin data.srcip.
# El fingerprint permite reconocer que pertenecen a la misma
# autenticacion aunque el evento no conserve la IP origen.
ssh_identity = ""
if rule_id in {"5715", "10001"}:
    import re

    ssh_user = (
        alert_json.get("data", {}).get("srcuser", "")
        or alert_json.get("data", {}).get("dstuser", "")
        or ""
    )

    fingerprint_match = re.search(
        r"SHA256:[A-Za-z0-9+/=]+",
        full_log
    )

    fingerprint = (
        fingerprint_match.group(0)
        if fingerprint_match
        else ""
    )

    if fingerprint:
        ssh_identity = f"{ssh_user}|{fingerprint}"
    elif ssh_user:
        ssh_identity = f"{ssh_user}|ssh-login"



# ============================================================
# SUPRESION DE CORREO PARA FIREWALL-DROP
# ============================================================
#
# La alerta permanece completamente en Wazuh y Active Response
# no se modifica. Solamente evitamos enviar el correo individual
# porque el dashboard PDF consolida:
#
#   - regla que disparo el bloqueo
#   - IPs atacantes
#   - ejecuciones reales de firewall-drop (regla 651)
#   - sistemas afectados
#   - volumen de intentos
#
# La regla 651 que Wazuh genera al ejecutar firewall-drop tiene
# nivel bajo y no cruza nuestro umbral de integracion, por lo
# que tampoco genera un correo individual.
#
if (
    rule_id in NO_EMAIL_RULES
    or (firewall_drop_configured and not send_immediately)
):
    sys.exit(0)


# ============================================================
# DATOS FIM / SYSCHECK
# ============================================================

# IMPORTANTE:
#
# Antes solamente guardabamos:
#
#   path
#   diff
#   size_after
#   uname_after
#
# Eso podia perder informacion importante entregada por Wazuh.
#
# Ahora conservamos TODO el objeto syscheck.

syscheck_data = alert_json.get(
    "syscheck",
    {}
)

if not isinstance(syscheck_data, dict):
    syscheck_data = {}


# ============================================================
# EVENTO COMPLETO PARA EL BUFFER
# ============================================================

alert_id = str(
    alert_json.get("id", "")
)

current_event = {
    "agent_groups": agent_groups,
    "recipients": recipients,
    "alert_id": alert_id,
    "timestamp": timestamp,
    "level": rule_level,
    "full_log": full_log,

    # Conservamos el objeto FIM COMPLETO.
    "syscheck": syscheck_data,

    # Estos campos adicionales mantienen compatibilidad con
    # cualquier procesamiento existente.
    "file_path": syscheck_data.get("path", ""),
    "file_diff": syscheck_data.get("diff", ""),
    "file_size": syscheck_data.get("size_after", "N/A"),
    "file_uname": syscheck_data.get("uname_after", "N/A"),

    # Conservamos tambien el JSON original del evento.
    # Esto permite recuperar informacion futura sin tener
    # que modificar nuevamente la estructura del buffer.
    "alert": alert_json,
}


# ============================================================
# ENVIO INMEDIATO
# ============================================================

# !!! LOCKED - ALERTAS INMEDIATAS DE SEGURIDAD !!!
#
# NO MODIFICAR LA LOGICA DE ENVIO INMEDIATO SIN UNA PETICION
# EXPLICITA DEL USUARIO Y PRUEBAS DE REGRESION COMPLETAS.
#
# Quedan congeladas las reglas de escalamiento/privilegios que
# requieren envio inmediato, incluyendo:
#   - 10004 = su -> root
#   - 10005 = SUDO -> root sin excepcion validada
#   - 10008 = sudo -i / escalamiento equivalente
#   - 10009 = otros escalamientos SUDO definidos por OrangeBox
#   - 5715 / 10001 = SSH exitoso (con su deduplicacion bloqueada arriba)
#
# No mover estas reglas al buffer ni cambiar su tratamiento sin
# autorizacion explicita y pruebas de regresion.
#
# !!! FIN CONTRATO LOCKED !!!
#
# ------------------------------------------------------------
# DEDUPLICACION PARA SSH
# ------------------------------------------------------------
#
# 5715 = regla nativa de SSH exitoso.
# 10001 = regla OrangeBox hija de 5715.
#
# Ambas representan el mismo evento de autenticacion SSH.
#
# La deduplicacion se realiza, en este orden, por:
#     1. agente + segundo + huella exacta del log
#     2. agente + IP origen + dia calendario
#     3. agente + fingerprint/identidad SSH + dia
#
# Esto NO afecta:
#     10004 = SU
#     10008 = SUDO
#     10009 = SUDO
#
# Esas reglas siguen enviandose siempre.
# ------------------------------------------------------------

if rule_id in {"5715", "10001"}:

    srcip = (
        alert_json
        .get("data", {})
        .get("srcip", "")
    )

    if not srcip:
        srcip = extract_ssh_source_ip(full_log)

    # El log bruto de sshd es el fallback normal para journald.
    # Si tampoco existe una IP, conservamos el comportamiento fail-open.
    # journald puede omitir data.srcip. La funcion de dedup
    # recupera la IP desde full_log cuando sea necesario.
    if ssh_already_notified(
        agent_id,
        srcip,
        timestamp,
        ssh_identity,
        full_log
    ):

        # SSH repetido desde la misma IP durante el mismo dia.
        #
        # La alerta SI queda registrada en Wazuh.
        # Simplemente no enviamos otro correo.
        try:
            with open("/var/ossec/logs/integrations.log", "a") as logf:
                logf.write(
                    "INFO custom-orangebox-email SSH dedup: "
                    f"rule={rule_id} agent={agent_id} "
                    f"srcip={srcip or 'unknown'} date={str(timestamp)[:10]}\\n"
                )
        except Exception:
            pass

        sys.exit(0)


# ============================================================
# PREPARAR DATOS FINALES
# ============================================================

if send_immediately:

    total_alerts = 1

    highest_level = rule_level

    final_data = {
        "agent_groups": agent_groups,
        "recipients": recipients,
        "agent_name": agent_name,
        "agent_ip": agent_ip,
        "agent_id": agent_id,
        "rule_id": rule_id,
        "description": description,
        "location": location,
        "groups": groups,
        "events": [
            current_event
        ]
    }

else:

    # ========================================================
    # AGRUPACION
    # ========================================================
    #
    # La clave sigue siendo:
    #
    #       agent_id + rule_id
    #
    # Nunca se mezclan:
    #
    #   agente A + regla 10410
    #   agente B + regla 10410
    #
    # ni:
    #
    #   agente A + regla 10410
    #   agente A + regla 10030
    #
    # ========================================================

    buffer_key = (
        f"buffer_{agent_id}_{rule_id}.json"
    )

    buffer_path = os.path.join(
        BUFFER_DIR,
        buffer_key
    )

    os.makedirs(
        BUFFER_DIR,
        exist_ok=True
    )

    buffer_data = {
        "first_seen": time.time(),
        "agent_groups": agent_groups,
        "recipients": recipients,
        "agent_name": agent_name,
        "agent_ip": agent_ip,
        "agent_id": agent_id,
        "rule_id": rule_id,
        "description": description,
        "location": location,
        "groups": groups,
        "max_level": rule_level,
        "events": [
            current_event
        ]
    }

    # --------------------------------------------------------
    # Intentamos crear el buffer de forma atomica.
    #
    # Si tenemos exito:
    #   somos el primer evento
    #   esperamos 10 minutos
    #   enviamos el correo.
    #
    # Si falla porque ya existe:
    #   otro proceso ya es propietario
    #   simplemente agregamos el evento.
    # --------------------------------------------------------

    try:

        create_first_buffer(
            buffer_path,
            buffer_data
        )

        # ----------------------------------------------------
        # SOMOS EL PRIMER EVENTO.
        #
        # Creamos un proceso hijo que esperara la ventana
        # de agrupacion mientras este proceso padre termina.
        # ----------------------------------------------------

        pid = os.fork()

        if pid > 0:
            sys.exit(0)

        # ----------------------------------------------------
        # PROCESO HIJO
        # ----------------------------------------------------
        #
        # Wazuh wazuh-integratord ejecuta las integraciones con
        # stdout/stderr conectados a un pipe y espera EOF antes
        # de continuar con la siguiente alerta.
        #
        # Este hijo debe desprenderse inmediatamente de esos
        # descriptores. Si conserva fd 1/2 abiertos mientras
        # duerme los 10 minutos, integratord queda bloqueado
        # durante toda la ventana de agrupacion y las alertas
        # posteriores (incluidas las inmediatas SSH/SU/SUDO)
        # se retrasan artificialmente.
        #
        # Reemplazamos stdin/stdout/stderr por /dev/null para
        # que el proceso hijo quede completamente desacoplado
        # del pipe del integrador.
        # ----------------------------------------------------

        os.setsid()

        devnull_fd = os.open(os.devnull, os.O_RDWR)

        try:
            os.dup2(devnull_fd, sys.stdin.fileno())
            os.dup2(devnull_fd, sys.stdout.fileno())
            os.dup2(devnull_fd, sys.stderr.fileno())
        finally:
            os.close(devnull_fd)

        time.sleep(WINDOW_SECONDS)

        # ----------------------------------------------------
        # Leer el buffer completo.
        # ----------------------------------------------------

        try:

            with open(
                buffer_path,
                "r"
            ) as f:

                final_data = json.load(f)

        except Exception as e:

            with open(
                "/var/ossec/logs/integrations.log",
                "a"
            ) as logf:

                logf.write(
                    "ERROR leyendo buffer "
                    f"{buffer_path}: {str(e)}\n"
                )

            try:
                os.remove(buffer_path)
            except FileNotFoundError:
                pass

            sys.exit(1)

        # ----------------------------------------------------
        # Eliminar buffer.
        # ----------------------------------------------------

        try:
            os.remove(buffer_path)
        except FileNotFoundError:
            pass

    except FileExistsError:

        # ----------------------------------------------------
        # Otro proceso ya creo el buffer.
        #
        # Simplemente agregamos el evento actual.
        # ----------------------------------------------------

        try:

            append_event_to_buffer(
                buffer_path,
                current_event,
                agent_name,
                agent_ip,
                agent_id,
                rule_id,
                description,
                location,
                groups,
                rule_level
            )

        except Exception as e:

            with open(
                "/var/ossec/logs/integrations.log",
                "a"
            ) as logf:

                logf.write(
                    "ERROR agregando evento al buffer "
                    f"{buffer_path}: {str(e)}\n"
                )

        # Este proceso NO envia correo.
        sys.exit(0)

    except Exception as e:

        with open(
            "/var/ossec/logs/integrations.log",
            "a"
        ) as logf:

            logf.write(
                "ERROR creando buffer "
                f"{buffer_path}: {str(e)}\n"
            )

        sys.exit(1)

    total_alerts = len(
        final_data.get("events", [])
    )

    highest_level = safe_int(
        final_data.get("max_level", 0)
    )


# ============================================================
# COLOR Y TEXTO DE CABECERA
# ============================================================

if vulnerability_event:
    severity_key = vulnerability_severity.upper()
    if severity_key == "CRITICAL":
        status_color = "#dc2626"
        status_text = "CRITICO"
    elif severity_key == "HIGH":
        status_color = "#ea580c"
        status_text = "ALTO"
    else:
        status_color = "#ca8a04"
        status_text = "MEDIO"

elif highest_level >= 12:
    status_color = "#dc2626"
    status_text = "CRITICO"

elif highest_level >= 7:
    status_color = "#f97316"
    status_text = "ADVERTENCIA"

else:
    status_color = "#4b5563"
    status_text = "INFORMACION"


# ============================================================
# ENCABEZADO
# ============================================================

if (
    send_immediately
    or total_alerts == 1
):

    if vulnerability_event:
        subtitulo_header = f"Vulnerabilidad {status_text}: {vulnerability_cve}"
        texto_contador = "1 vulnerabilidad detectada (CVE/agente)"
    else:
        subtitulo_header = (
            f"Alerta de Seguridad: Nivel "
            f"{highest_level} ({status_text})"
        )
        texto_contador = (
            "1 Alerta registrada "
            "(Evento unico)"
        )

else:

    subtitulo_header = (
        f"Maximo Nivel de Alerta en Rafaga: "
        f"{highest_level} ({status_text})"
    )

    texto_contador = (
        f"{total_alerts} Alertas registradas "
        "(Eventos consolidados)"
    )


# ============================================================
# CONSTRUCCION DEL HISTORIAL FIM
# ============================================================

log_history_html = ""
fim_details_html = ""


# ============================================================
# FIM:
#
# AHORA SE MUESTRAN TODOS LOS EVENTOS.
#
# Antes solamente:
#
#     last_event = events[-1]
#
# Por eso un correo con 25 archivos mostraba solamente
# el ultimo archivo.
#
# Ahora cada evento tiene:
#
#   archivo
#   propietario
#   tamaño
#   atributos modificados
#   hashes
#   diff si existe
#   log crudo
#
# ============================================================

fim_event_counter = 0

# Recorre los eventos FIM agrupados para construir el detalle de auditoría del correo.
for idx, ev in enumerate(
    final_data.get("events", []),
    start=1
):

    syscheck = ev.get(
        "syscheck",
        {}
    )

    if not isinstance(syscheck, dict):
        syscheck = {}

    file_path = syscheck.get(
        "path",
        ev.get("file_path", "")
    )

    if not file_path:
        continue

    fim_event_counter += 1

    file_diff = syscheck.get(
        "diff",
        ev.get("file_diff", "")
    )

    file_diff = str(
        file_diff or ""
    ).strip()

    file_size = syscheck.get(
        "size_after",
        ev.get("file_size", "N/A")
    )

    file_uname = syscheck.get(
        "uname_after",
        ev.get("file_uname", "N/A")
    )

    changed_fields = syscheck.get(
        "changed_attributes",
        syscheck.get(
            "changed_fields",
            ""
        )
    )

    # Captura el modo, tipo de evento y atribucion Who-Data entregados por FIM.
    fim_mode = syscheck.get("mode", "N/A")
    fim_event = syscheck.get("event", "N/A")
    audit_data = syscheck.get("audit", {})
    if not isinstance(audit_data, dict):
        audit_data = {}

    audit_user = audit_data.get("user", {})
    if not isinstance(audit_user, dict):
        audit_user = {}

    audit_process = audit_data.get("process", {})
    if not isinstance(audit_process, dict):
        audit_process = {}

    audit_group = audit_data.get("group", {})
    if not isinstance(audit_group, dict):
        audit_group = {}

    audit_effective_user = audit_data.get("effective_user", {})
    if not isinstance(audit_effective_user, dict):
        audit_effective_user = {}

    # --------------------------------------------------------
    # Algunos eventos FIM pueden traer informacion de hashes
    # aunque no tengan diff de contenido.
    # --------------------------------------------------------

    hash_rows = ""

    # Incluye únicamente los hashes posteriores que Wazuh entregó en el evento FIM.
    for hash_name in (
        "md5_after",
        "sha1_after",
        "sha256_after"
    ):

        if hash_name in syscheck:

            hash_rows += f"""
            <tr class="ob-detail-row">
                <td colspan="2" style="padding:7px 10px;
                    border-bottom:1px solid #e2e8f0;
                    font-size:12px;line-height:1.45;color:#0f172a;
                    overflow-wrap:anywhere;">
                    <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">{esc(hash_name)}:</strong>
                    <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;word-break:normal;">{esc(syscheck.get(hash_name))}</span>
                </td>
            </tr>
            """

    # --------------------------------------------------------
    # Atributos modificados.
    # --------------------------------------------------------

    changed_html = ""

    if isinstance(changed_fields, list):

        changed_text = ", ".join(
            str(x)
            # Convierte la lista de atributos modificados en texto legible para el detalle FIM.
            for x in changed_fields
        )

    else:

        changed_text = str(
            changed_fields or ""
        )

    if changed_text:

        changed_html = f"""
        <tr class="ob-detail-row">
            <td colspan="2" style="padding:7px 10px;
                border-bottom:1px solid #e2e8f0;
                font-size:12px;line-height:1.45;color:#0f172a;
                overflow-wrap:anywhere;">
                <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Atributos modificados:</strong>
                <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;word-break:normal;">{esc(changed_text)}</span>
            </td>
        </tr>
        """

    # --------------------------------------------------------
    # Modo FIM y atribucion Who-Data.
    # Solo se muestran datos que realmente vinieron en el evento.
    # --------------------------------------------------------

    audit_rows = f"""
    <tr class="ob-detail-row">
        <td colspan="2" style="padding:7px 10px;
            border-bottom:1px solid #e2e8f0;
            font-size:12px;line-height:1.45;color:#0f172a;
            overflow-wrap:anywhere;">
            <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Modo / evento FIM:</strong>
            <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;">{esc(fim_mode)} / {esc(fim_event)}</span>
        </td>
    </tr>
    """

    audit_process_name = audit_process.get("name")
    audit_process_id = audit_process.get("id")
    audit_process_cwd = audit_process.get("cwd")
    audit_parent_name = audit_process.get("parent_name")
    audit_parent_pid = audit_process.get("ppid")
    audit_user_name = audit_user.get("name")
    audit_user_id = audit_user.get("id")
    audit_group_name = audit_group.get("name")
    audit_effective_user_name = audit_effective_user.get("name")

    if audit_user_name or audit_user_id:
        audit_rows += f"""
        <tr class="ob-detail-row">
            <td colspan="2" style="padding:7px 10px;
                border-bottom:1px solid #e2e8f0;
                font-size:12px;line-height:1.45;color:#0f172a;
                overflow-wrap:anywhere;">
                <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Usuario / UID:</strong>
                <span style="display:inline-block;width:58%;vertical-align:top;">{esc(audit_user_name or "N/A")} ({esc(audit_user_id or "N/A")})</span>
            </td>
        </tr>
        """

    if audit_group_name or audit_effective_user_name:
        audit_rows += f"""
        <tr class="ob-detail-row">
            <td colspan="2" style="padding:7px 10px;
                border-bottom:1px solid #e2e8f0;
                font-size:12px;line-height:1.45;color:#0f172a;
                overflow-wrap:anywhere;">
                <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Grupo / usuario efectivo:</strong>
                <span style="display:inline-block;width:58%;vertical-align:top;">{esc(audit_group_name or "N/A")} / {esc(audit_effective_user_name or "N/A")}</span>
            </td>
        </tr>
        """

    if audit_process_name or audit_process_id:
        audit_rows += f"""
        <tr class="ob-detail-row">
            <td colspan="2" style="padding:7px 10px;
                border-bottom:1px solid #e2e8f0;
                font-size:12px;line-height:1.45;color:#0f172a;
                overflow-wrap:anywhere;">
                <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Proceso / PID:</strong>
                <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;word-break:break-all;">{esc(audit_process_name or "N/A")} ({esc(audit_process_id or "N/A")})</span>
            </td>
        </tr>
        """

    if audit_parent_name or audit_parent_pid:
        audit_rows += f"""
        <tr class="ob-detail-row">
            <td colspan="2" style="padding:7px 10px;
                border-bottom:1px solid #e2e8f0;
                font-size:12px;line-height:1.45;color:#0f172a;
                overflow-wrap:anywhere;">
                <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Proceso padre / PPID:</strong>
                <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;word-break:break-all;">{esc(audit_parent_name or "N/A")} ({esc(audit_parent_pid or "N/A")})</span>
            </td>
        </tr>
        """

    if audit_process_cwd:
        audit_rows += f"""
        <tr class="ob-detail-row">
            <td colspan="2" style="padding:7px 10px;
                border-bottom:1px solid #e2e8f0;
                font-size:12px;line-height:1.45;color:#0f172a;
                overflow-wrap:anywhere;">
                <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Directorio de trabajo:</strong>
                <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;">{esc(audit_process_cwd)}</span>
            </td>
        </tr>
        """

    # --------------------------------------------------------
    # Diff.
    #
    # Si existe, se muestra exactamente.
    #
    # Si no existe, NO decimos que Wazuh "no adjunto"
    # diferencias. Indicamos que el evento no contiene
    # diff de contenido.
    # --------------------------------------------------------

    if file_diff:

        diff_html = f"""
        <pre style="margin: 0; color: #38bdf8;
            font-family: monospace;
            white-space: pre-wrap;
            font-size: 12px;
            line-height: 1.5;
            text-align: left;">{esc(file_diff)}</pre>
        """

    else:

        diff_html = """
        <div style="color: #94a3b8;
            font-family: monospace;
            font-size: 12px;">
            Este evento FIM no contiene un diff de contenido.
            Se muestran los atributos y hashes disponibles.
        </div>
        """

    fim_details_html += f"""
    <tr>
        <td colspan="2"
            style="padding: 12px 16px;
            background-color: #f1f5f9;
            font-size: 13px;
            font-weight: 700;
            color: #1e293b;
            border-bottom: 1px solid #cbd5e1;">

            Auditoria de Integridad (FIM)
            - Evento {idx}/{total_alerts}

        </td>
    </tr>

    <tr class="ob-detail-row">
        <td colspan="2" style="padding:8px 10px;
            border-bottom:1px solid #e2e8f0;
            font-size:12px;line-height:1.45;color:#0f172a;
            overflow-wrap:anywhere;">
            <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Ruta del archivo:</strong>
            <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;font-weight:bold;word-break:normal;">{esc(file_path)}</span>
        </td>
    </tr>

    <tr class="ob-detail-row">
        <td colspan="2" style="padding:8px 10px;
            border-bottom:1px solid #e2e8f0;
            font-size:12px;line-height:1.45;color:#0f172a;
            overflow-wrap:anywhere;">
            <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#475569;">Propietario / tamaño:</strong>
            <span style="display:inline-block;width:58%;vertical-align:top;">{esc(file_uname)} ({esc(file_size)} bytes)</span>
        </td>
    </tr>

    {audit_rows}

    {changed_html}

    {hash_rows}

    <tr>
        <td colspan="2"
            style="padding: 12px 16px;
            background-color: #f8fafc;
            font-size: 13px;
            font-weight: 700;
            color: #334155;
            border-bottom: 1px solid #cbd5e1;">

            Modificaciones Exactas en el Contenido (Diff):

        </td>
    </tr>

    <tr>
        <td colspan="2"
            style="padding: 14px;
            background-color: #1e293b;">

            {diff_html}

        </td>
    </tr>
    """


# ============================================================
# HISTORIAL DE LOGS CRUDOS
# ============================================================

# Recorre los eventos FIM agrupados para construir el detalle de auditoría del correo.
for idx, ev in enumerate(
    final_data.get("events", []),
    start=1
):

    log_history_html += f"""
    <div style="
        margin-bottom: 12px;
        border-bottom: 1px dashed #cbd5e1;
        padding-bottom: 10px;
    ">

        <span style="
            color: #475569;
            font-weight: bold;
        ">
            [{idx}/{total_alerts}]
            ({esc(ev.get('timestamp', 'N/A'))}):
        </span>

        <br/>

        <pre style="
            margin: 5px 0 0 0;
            color: #b91c1c;
            font-family: monospace;
            white-space: pre-wrap;
            overflow-wrap: break-word;
            word-break: normal;
            width: 100%;
            max-width: 100%;
            box-sizing: border-box;
            overflow: hidden;
            font-size: 13px;
            line-height: 1.4;
        ">{format_log_for_html(ev.get('full_log', ''))}</pre>

    </div>
    """


# ============================================================
# URL DINAMICA WAZUH
# ============================================================

wazuh_url = (
    "https://wazuh.example.invalid/app/threat-hunting"
    "#/overview/?tab=general&tabView=events"
    f"&agentId={final_data['agent_id']}"
    "&_a=(filters:!(('$state':(store:appState),"
    "meta:(alias:'-%20Level%2012%20or%20above%20alerts',"
    "disabled:!f,index:'wazuh-alerts-*',key:query,"
    "negate:!f,type:custom,value:"
    "'%7B%22bool%22:%7B%22must%22:%5B%5D,"
    "%22filter%22:%5B%7B%22bool%22:%7B"
    "%22should%22:%5B%7B%22range%22:%7B"
    "%22rule.level%22:%7B%22gte%22:12%7D%7D%7D%5D,"
    "%22minimum_should_match%22:1%7D%7D%5D,"
    "%22should%22:%5B%5D,%22must_not%22:%5B%5D%7D%7D'),"
    "query:(bool:(filter:!((bool:"
    "(minimum_should_match:1,should:!((range:"
    "(rule.level:(gte:12))))))),must:!(),"
    "must_not:!(),should:!())))),"
    "query:(language:kuery,query:''))"
    "&_g=(filters:!(),refreshInterval:"
    "(pause:!t,value:0),time:(from:now-24h,to:now))"
)


# Fila de datos normal para alertas con respuesta activa configurada.
def format_timeout(seconds):
    """Convierte el timeout de Active Response a una duración legible para el correo."""
    if seconds is None:
        return "no especificado"
    if seconds <= 0:
        return "sin timeout definido"
    if seconds % 86400 == 0:
        days = seconds // 86400
        return f"{days} día" if days == 1 else f"{days} días"
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return f"{hours} hora" if hours == 1 else f"{hours} horas"
    if seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minuto" if minutes == 1 else f"{minutes} minutos"
    return f"{seconds} segundos"


blocked_ip_html = ""
if is_blocked_alert:
    timeout_label = format_timeout(firewall_drop_timeout)
    if firewall_drop_configured:
        status_detail = "firewall-drop configurado; ejecución pendiente de confirmar"
        location_detail = firewall_drop_policy.get("location", "no especificado")
        selector_detail = ", ".join(firewall_drop_policy.get("matched_by", []))
    elif firewall_drop_unknown:
        status_detail = "No fue posible verificar la configuración de Active Response"
        location_detail = "no verificado"
        selector_detail = firewall_drop_policy.get("error", "error desconocido")
    else:
        status_detail = "NO BLOQUEADA: no hay firewall-drop configurado para esta regla"
        location_detail = "no aplica"
        selector_detail = "No coincide con ningún selector rules_id, rules_group o level"

    # Tabla interna de una sola columna: evita anchos porcentuales,
    # desplazamientos por margin-left y elementos inline-block que Gmail
    # Android puede interpretar como una fila demasiado ancha.
    blocked_ip_html = f"""
                            <tr class="ob-detail-row">
                                <td colspan="2" style="padding:8px 10px;
                                    border-bottom:1px solid #cbd5e1;
                                    color:#0f172a;font-size:12px;line-height:1.45;
                                    overflow-wrap:break-word;word-wrap:break-word;">
                                    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
                                           style="width:100%;max-width:100%;table-layout:fixed;border-collapse:collapse;">
                                        <tr>
                                            <td style="padding:0 0 5px;color:#334155;font-weight:700;font-size:12px;
                                                       line-height:17px;white-space:normal;word-break:break-word;">
                                                Active Response
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0 0 8px;color:#0f172a;font-weight:700;font-size:13px;
                                                       line-height:18px;white-space:normal;word-break:break-all;">
                                                {esc(source_ip or 'IP no disponible en el evento')}
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0 0 2px;color:#475569;font-weight:700;font-size:11px;
                                                       line-height:15px;">
                                                Estado
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0 0 7px;color:#0f172a;font-size:12px;line-height:17px;
                                                       white-space:normal;word-break:break-word;">
                                                {esc(status_detail)}
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0 0 2px;color:#475569;font-weight:700;font-size:11px;
                                                       line-height:15px;">
                                                Acción / tiempo / ejecución
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0 0 7px;color:#0f172a;font-size:12px;line-height:17px;
                                                       white-space:normal;word-break:break-word;">
                                                firewall-drop · {esc(timeout_label)} · {esc(location_detail)}
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0 0 2px;color:#475569;font-weight:700;font-size:11px;
                                                       line-height:15px;">
                                                Selector
                                            </td>
                                        </tr>
                                        <tr>
                                            <td style="padding:0;color:#475569;font-size:11px;line-height:16px;
                                                       white-space:normal;word-break:break-all;">
                                                {esc(selector_detail)}
                                            </td>
                                        </tr>
                                    </table>
                                </td>
                            </tr>
                            """


# ============================================================
# PLANTILLA HTML CORPORATIVA ORANGEBOX
# ============================================================

html_template = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="x-apple-disable-message-reformatting">
    <style>
        /* ORANGEBOX MOBILE EMAIL FIX */
        @media only screen and (max-width:480px) {{
            .ob-card {{ width:100% !important; max-width:100% !important; }}
            .ob-content {{ padding-left:8px !important; padding-right:8px !important; }}
            .ob-details-table {{ width:100% !important; max-width:100% !important; table-layout:fixed !important; }}
            /* Each detail field spans the full table width; no mobile-only
               table-cell transformation is required. */
        }}
    </style>
    <title>Alerta Wazuh: Nivel {highest_level} en {esc(final_data['agent_name'])}</title>
</head>

<body style="
    margin:0;
    padding:12px;
    background-color:#1e2a3e;
    font-family:Arial,Helvetica,sans-serif;
">

<!-- CONTENEDOR PRINCIPAL -->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
       style="width:100%;background-color:#1e2a3e;">
    <tr>
        <td align="center" style="padding:10px 0;">

            <!-- TARJETA ORANGEBOX -->
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
                   align="center"
                   class="ob-card"
                   style="
                       width:100%;
                       max-width:720px;
                       width:100%;
                       table-layout:fixed;
                       background-color:#2d3a4e;
                       border:1px solid #42516a;
                       border-radius:20px;
                   ">

                <!-- HEADER -->
                <tr>
                    <td align="center"
                        style="
                            padding:28px 24px 22px;
                            background-color:#2d3a4e;
                            border-radius:20px 20px 0 0;
                        ">

                        <img src="https://www.orangebox.cl/obox/img/logo-dark.png"
                             alt="OrangeBox"
                             border="0"
                             width="220"
                             style="
                                 display:block;
                                 width:220px;
                                 max-width:75%;
                                 height:auto;
                                 margin:0 auto 12px;
                             ">

                        <div style="
                            color:#ffffff;
                            font-size:22px;
                            line-height:28px;
                            font-weight:700;
                            letter-spacing:-0.3px;
                        ">
                            OrangeBox
                            <span style="color:#f97316;">Seguridad</span>
                        </div>

                        <div style="
                            display:inline-block;
                            margin-top:12px;
                            padding:6px 16px;
                            background-color:#45556c;
                            color:#e2e8f0;
                            border-radius:999px;
                            font-size:13px;
                            line-height:18px;
                            font-weight:700;
                        ">
                            {subtitulo_header}
                        </div>

                    </td>
                </tr>

                <!-- CONTENIDO -->
                <tr>
                    <td class="ob-content" style="padding:0 8px 4px;">

                        <!-- TABLA PRINCIPAL -->
                        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
                               class="ob-details-table"
                               style="
                                   width:100%;
                                   background-color:#eef2ff;
                                   max-width:100%;
                                   table-layout:fixed;
                                   box-sizing:border-box;
                                   border:1px solid #cbd5e1;
                                   border-collapse:separate;
                                   border-radius:14px;
                               ">

                            <!-- CABECERA DE ALERTA -->
                            <tr>
                                <td colspan="2"
                                    style="
                                        padding:16px 18px;
                                        background-color:{status_color};
                                        border-radius:13px 13px 0 0;
                                        text-align:center;
                                    ">

                                    <div style="
                                        color:#ffffff;
                                        font-size:16px;
                                        line-height:22px;
                                        font-weight:800;
                                    ">
                                        ID Regla {esc(final_data['rule_id'])}
                                    </div>

                                    <div style="
                                        margin-top:4px;
                                        color:#ffffff;
                                        font-size:15px;
                                        line-height:21px;
                                        font-weight:700;
                                    ">
                                        {esc(final_data['description'])}
                                    </div>

                                </td>
                            </tr>

                            <!-- DATOS EN FORMATO TABLA -->
                            <tr class="ob-detail-row">
                                <td colspan="2" style="padding:8px 10px;
                                    border-bottom:1px solid #cbd5e1;
                                    color:#0f172a;font-size:13px;line-height:1.45;
                                    overflow-wrap:anywhere;">
                                    <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#334155;font-size:12px;">Agente afectado:</strong>
                                    <span style="display:inline-block;width:58%;vertical-align:top;font-weight:700;word-break:normal;">{esc(final_data['agent_name'])} ({esc(final_data['agent_ip'])})</span>
                                </td>
                            </tr>

                            {blocked_ip_html}

                            <tr class="ob-detail-row">
                                <td colspan="2" style="padding:8px 10px;
                                    border-bottom:1px solid #cbd5e1;
                                    color:#0f172a;font-size:13px;line-height:1.45;
                                    overflow-wrap:anywhere;">
                                    <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#334155;font-size:12px;">Origen / ubicación:</strong>
                                    <span style="display:inline-block;width:58%;vertical-align:top;font-family:monospace;word-break:normal;">{esc(final_data['location'])}</span>
                                </td>
                            </tr>

                            <tr class="ob-detail-row">
                                <td colspan="2" style="padding:8px 10px;
                                    border-bottom:1px solid #cbd5e1;
                                    color:#0f172a;font-size:12px;line-height:1.45;
                                    overflow-wrap:anywhere;">
                                    <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#334155;">Categoría / grupo:</strong>
                                    <span style="display:inline-block;width:58%;vertical-align:top;word-break:normal;">{esc(final_data['groups'])}</span>
                                </td>
                            </tr>

                            <tr class="ob-detail-row">
                                <td colspan="2" style="padding:8px 10px;
                                    color:#0f172a;font-size:13px;line-height:1.45;
                                    overflow-wrap:anywhere;">
                                    <strong style="display:inline-block;width:170px;max-width:40%;box-sizing:border-box;vertical-align:top;padding-right:12px;color:#334155;font-size:12px;">Estado del evento:</strong>
                                    <span style="display:inline-block;width:58%;vertical-align:top;font-weight:700;">{texto_contador}</span>
                                </td>
                            </tr>

                            <!-- FIM -->
                            {fim_details_html}

                            <!-- LOGS CRUDOS -->
                            <tr>
                                <td colspan="2"
                                    style="
                                        padding:12px 16px;
                                        background-color:#f8fafc;
                                        border-top:1px solid #cbd5e1;
                                        color:#334155;
                                        font-size:13px;
                                        line-height:18px;
                                        font-weight:700;
                                    ">
                                    Historial de Logs Crudos de Wazuh
                                </td>
                            </tr>

                            <tr>
                                <td colspan="2"
                                    style="
                                        padding:16px;
                                        background-color:#ffffff;
                                        border-radius:0 0 13px 13px;
                                    ">
                                    {log_history_html}
                                </td>
                            </tr>

                        </table>
                    </td>
                </tr>

                <!-- BOTON -->
                <tr>
                    <td align="center" style="padding:20px 20px 22px;">

                        <table role="presentation" cellpadding="0" cellspacing="0" border="0" align="center"
                               style="border-collapse:separate;">
                            <tr>
                                <td align="center"
                                    bgcolor="#f97316"
                                    style="
                                        background-color:#f97316;
                                        border-radius:999px;
                                        padding:12px 28px;
                                    ">
                                    <a href="{wazuh_url}"
                                       style="
                                           display:block;
                                           color:#ffffff;
                                           text-decoration:none;
                                           font-size:15px;
                                           line-height:20px;
                                           font-weight:700;
                                       ">
                                        Investigar Agente en Wazuh Dashboard
                                    </a>
                                </td>
                            </tr>
                        </table>

                    </td>
                </tr>

                <!-- FOOTER -->
                <tr>
                    <td align="center"
                        style="
                            padding:16px 20px 18px;
                            background-color:#2d3a4e;
                            border-top:1px solid #42516a;
                            border-radius:0 0 20px 20px;
                        ">

                        <div style="
                            color:#cbd5e1;
                            font-size:12px;
                            line-height:18px;
                        ">
                            Mensaje automatizado de
                            <strong>OrangeBox SOC &amp; CyberSecurity</strong>
                        </div>

                        <div style="
                            margin-top:2px;
                            color:#cbd5e1;
                            font-size:12px;
                            line-height:18px;
                        ">
                            Por favor, no responda a este correo de alerta.
                        </div>

                        <div style="
                            margin-top:7px;
                            color:#94a3b8;
                            font-size:11px;
                            line-height:16px;
                        ">
                            Alertas procesadas por Wazuh SIEM.
                        </div>

                    </td>
                </tr>

            </table>
        </td>
    </tr>
</table>

</body>
</html>
"""


# ============================================================
# PREPARAR CORREO
# ============================================================

msg = MIMEMultipart("alternative")

if vulnerability_event:
    subject_prefix = f"[VULNERABILIDAD {vulnerability_severity.upper()}] "
else:
    subject_prefix = (
        f"[{total_alerts} EVENTOS] "
        if total_alerts > 1
        else ""
    )

msg["Subject"] = (
    f"{subject_prefix}"
    f"Wazuh Alert Lvl {highest_level} - "
    f"{final_data['agent_name']} "
    f"({final_data['description'][:35]})"
)

msg["From"] = (
    "Wazuh SOC <wazuh@example.com>"
)

final_recipients = final_data.get("recipients", recipients)

if not isinstance(final_recipients, list) or not final_recipients:
    final_recipients = [DEFAULT_ALERT_RECIPIENT]

msg["To"] = ", ".join(final_recipients)

msg.attach(
    MIMEText(
        html_template,
        "html"
    )
)


# ============================================================
# ENTREGA LOCAL RESILIENTE MEDIANTE POSTFIX MAILDROP
# ============================================================
#
# No usamos SMTP TCP contra localhost:25.
#
# /usr/sbin/sendmail entrega el mensaje al maildrop local de
# Postfix mediante postdrop. Esto permite aceptar el mensaje
# incluso cuando el daemon Postfix esta temporalmente detenido.
#
# Si Postfix esta abajo:
#     custom integration -> maildrop -> mensaje persistente
#
# Cuando Postfix vuelve:
#     pickup -> queue -> entrega SMTP
#
# IMPORTANTE:
#     - No tocar la logica de alertas inmediatas.
#     - No tocar la deduplicacion SSH.
#     - No tocar el buffer de 10 minutos.
#
try:

    sendmail = subprocess.run(
        ["/usr/sbin/sendmail", "-t", "-i"],
        input=msg.as_string(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        check=False,
    )

    if sendmail.returncode != 0:

        detail = (
            sendmail.stderr.strip()
            or sendmail.stdout.strip()
            or f"sendmail exit={sendmail.returncode}"
        )

        with open(
            "/var/ossec/logs/integrations.log",
            "a"
        ) as logf:

            logf.write(
                "ERROR entregando correo al maildrop Postfix "
                "en custom-orangebox-email: "
                f"{detail}\n"
            )

except Exception as e:

    try:

        with open(
            "/var/ossec/logs/integrations.log",
            "a"
        ) as logf:

            logf.write(
                "ERROR entregando correo al maildrop Postfix "
                "en custom-orangebox-email: "
                f"{type(e).__name__}: {e}\n"
            )

    except Exception:
        pass