# OrangeBox Behavior

Documentación de `orangebox-behavior.xml`.

## 10610 — Escáner

Detecta mediante auditd herramientas clasificadas como `scanner`. Es nivel 14 e inmediata y no aplica `firewall-drop` por sí sola.

## 10611 — Reconocimiento

Detecta mediante auditd comandos clasificados como `recon`. Es la señal base de las correlaciones 10612 y 10613.

## 10612 — Reconocimiento repetido

Requiere tres eventos 10611, comandos auditados diferentes y la misma `location` dentro de 5 minutos.

## 10613 — Reconocimiento seguido de sudo → root

Se activa cuando el evento actual es `10005` y existe una coincidencia previa de `10611` dentro de 10 minutos. No debe asumirse que auditd y journald entreguen la misma `location`; la correlación se apoya directamente en el SID `10611`.

## 10614 — Cadena de comportamiento

Correlaciona tres eventos del grupo `orangebox_behavior` dentro de 10 minutos y en la misma `location`. Es una correlación amplia y puede participar en correlaciones posteriores, por lo que cualquier cambio debe probar posibles cascadas.

## Relación con el alertamiento

Las reglas que deben generar correo inmediato utilizan la marca funcional `orangebox_immediate`. No se deben convertir estas correlaciones en reglas hijas directas de `10001`, `10004` o `10005` sin comprobar que los IDs base sigan llegando intactos a la integración de correo.

## Pruebas

Validar 10610, 10611, 10612, 10613 y 10614 por separado y comprobar que 10001/10005 conserven su comportamiento cuando no corresponde una correlación.


## 20055 — Excepción de Zimbra

Silencia la alerta `10610` solamente cuando el agente pertenece al grupo Wazuh `zimbra` y el evento auditd corresponde exactamente al chequeo interno de Zimbra:

```text
/usr/bin/nc -w 15 localhost 7171
CWD=/opt/zimbra
AUID/UID/GID=zimbra
```

La excepción está respaldada por la CDB dinámica `orangebox-zimbra-agents`. No se excluye `nc` de forma global: cualquier otro uso de `nc` mantiene la detección `10610`.

## 20084 — Excepción Zimbra para registros auditd SYSCALL

La alerta recibida contiene un registro SYSCALL de execve, pero no incorpora los registros EXECVE ni CWD. Por eso no es posible validar los argumentos de nc ni el destino/puerto a partir de ese evento.

La regla 20084 silencia únicamente eventos que cumplan simultáneamente estas condiciones: agente perteneciente a la CDB dinámica orangebox-zimbra-agents, ejecución exitosa x86_64 sin TTY, comm="nc", exe="/usr/bin/ncat", clave audit-wazuh-c y todas las identidades auditadas (AUID, UID, GID, EUID, SUID, FSUID, EGID, SGID, FSGID) iguales a zimbra.

**Límite deliberado:** como el evento no entrega argv ni CWD, la excepción no puede garantizar que el destino sea localhost:7171. Por tanto, también silenciará otra invocación de ese mismo ejecutable que se realice con la misma identidad y huella de proceso en un agente del grupo zimbra. No silencia ncat para otros usuarios, agentes fuera del perfil, TTY interactiva ni otros ejecutables.

La excepción original 20055 se conserva y sigue siendo más estricta: exige el comando completo /usr/bin/nc -w 15 localhost 7171 y CWD=/opt/zimbra.
