# OrangeBox Wazuh — pruebas de regresión

Este directorio contiene pruebas de desarrollo. **No forma parte de la configuración que se despliega en `/var/ossec`** y no debe copiarse al Manager durante una instalación normal.

Las pruebas públicas usan fixtures sintéticas, dominios reservados y direcciones TEST-NET. No deben añadirse logs, IOC operacionales, IPs, hostnames, correos ni datos de clientes reales.

## Cobertura

| Archivo | Tipo | Cobertura |
|---|---|---|
| `test_orangebox_active_response.py` | Unitarias | Selectores por SID/grupo/nivel, timeouts, deshabilitación e interpretación de `ossec.conf`. |
| `test_ioc_updater_contract.py` | Contrato | Parser y validación de fuentes IOC, CDB, protección de secretos y autorización de cambios. |
| `test_vulnerability_alerts.py` | Unitarias | Consolidación CVE/agente, deduplicación, outbox SQLite y opciones de ejecución. |
| `test_orangebox_php2shell.py` | Unitarias | Patrones PHP2Shell/PEAR, correlación, IOC/proxies y política de respuesta. |
| `test_orangebox_hardening.py` | Regresión estructural | Excepciones FIM Snap, CloudLinux y BitNinja con identidades ficticias. |
| `test_operational_noise_exceptions.py` | Regresión estructural | Excepciones Google Cloud, FIM, Who-Data, SSH local y límites de alertamiento. |
| `test_orangebox_email_integration.py` | Regresión funcional | Dispatcher del integrador, excepciones FIM globales/por perfil y supresión solo de correo. |
| `test_orangebox_email_and_web_exceptions.py` | Regresión funcional | Reordenamientos Google, URL `unix:`, WordPress 10059 y política `firewall-drop`. |
| `test_mail_password_spraying.py` | Regresión funcional | Decoder hermano Postfix SASL y correlación de password spraying 10711. |
| `test_wordpress_web_attack_rules.py` | Regresión de reglas | REST Batch, enumeración PHP en uploads, correlación por IP y proxies de ejemplo. |
| `test_custom_orangebox_email_html.py` | Regresión funcional | Escape HTML, formato y presentación del correo. |
| `test_public_rule_exceptions.py` | Regresión estructural | Excepciones sanitizadas propias de la distribución pública y sus límites. |
| `test_agent_audit_rotation_contract.sh` | Contrato | Precondiciones del instalador y contrato de rotación auditd. |
| `test_agent_audit_rotation.sh` | Funcional | Rotación simulada, gzip, retención y preservación de archivos externos. |
| `test_orangebox_yara_scope.py` | Regresión estructural | Alcance de YARA y conexión del Active Response. |
| `test_zimbra_mail_log_sources.py` | Regresión estructural/patrones | Fuentes MTA/ClamAV/Freshclam y exclusiones de ruido. |
| `test-ioc-active-response.sh` | Integración | Requiere Manager y `wazuh-logtest`; la fixture publicada usa una dirección TEST-NET. |
| `fixtures/web-ioc-99906.log` | Fixture sintética | Muestra de access log con indicadores reservados para documentación. |

## Requisitos

Para las pruebas unitarias se necesita Python 3 y la biblioteca estándar. No requieren conexión al Indexer ni envían correos.

Las pruebas de shell requieren Bash y utilidades GNU. La prueba de integración requiere:

- `/var/ossec/bin/wazuh-logtest`;
- configuración instalada en `/var/ossec/etc/ossec.conf`;
- reglas, decoders y CDB correspondientes;
- permisos de lectura.

La integración es de solo lectura: `wazuh-logtest` no ejecuta Active Response ni demuestra que un Agent haya aplicado un bloqueo. La ejecución real debe comprobarse aparte en el Manager y en el firewall del Agent.

## Ejecución

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_agent_audit_rotation.sh
sudo bash tests/test-ioc-active-response.sh
```

En una estación sin Wazuh Manager, omite la prueba de integración.

## Cómo agregar una prueba

1. Reproduce el caso con una muestra mínima.
2. Añade casos positivos y negativos que protejan el alcance de la detección.
3. Usa exclusivamente direcciones TEST-NET (RFC 5737), dominios `example.*`, correos ficticios y hostnames reservados.
4. No publiques IOC confirmadas de uso privado, logs, capturas ni identificadores de cliente.
5. Ejecuta la suite completa y las validaciones de sintaxis/configuración antes del commit.

## CI

`.github/workflows/vulnerability-alerts-tests.yml` compila Python, valida Bash/XML, ejecuta las pruebas unitarias y comprueba el contrato de rotación auditd. La integración dependiente de un Manager real se ejecuta manualmente; la CI no activa bloqueos ni despliega archivos.
