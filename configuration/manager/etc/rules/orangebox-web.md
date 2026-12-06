# OrangeBox Web

Documentación de `orangebox-web.xml`.

## Para qué sirve

Estas reglas agregan contexto a los errores HTTP 4xx para distinguir tres cosas que a primera vista se parecen bastante:

1. autenticación web fallida;
2. fuerza bruta sobre autenticación;
3. reconocimiento de archivos sensibles.

La gracia está en no tratar todo 404 como ataque ni todo 401 como brute force. Porque ahí terminamos alertando hasta al navegador, po.

## Flujo de detección

```text
31101 HTTP 4xx
   ├── 10024 → 401/403
   │             └── 10025 → múltiples 401/403 desde la misma IP
   │
   └── 10023 → URL sensible con 401/403/404
                 └── 10026 → múltiples intentos desde la misma IP
```

### 10024 — HTTP 401/403

Es la regla base. Parte de `31101` y conserva solo respuestas `401` y `403`.

No intenta determinar todavía si hay ataque. Solo deja identificado el evento de autenticación web fallida.

### 10023 — URL sensible

También parte directamente de `31101`, pero busca rutas que suelen interesar durante reconocimiento:

- `.env`;
- `.aws`;
- configuración de Google Cloud;
- OCI;
- OpenAI;
- `wp-config.php`;
- variantes bajo `@fs`.

Incluye `404` a propósito. Que el archivo no exista no cambia el hecho de que alguien está preguntando específicamente por una ruta sensible.

### 10025 — Fuerza bruta web

Correlaciona `10` eventos `10024` en `15` segundos desde la misma IP.

Las URLs sensibles se excluyen porque ya tienen su propio camino (`10023` → `10026`). Así evitamos que el mismo scanner termine clasificado simultáneamente como brute force y reconocimiento de secretos.

**MITRE:** `T1110`.

### 10026 — Reconocimiento automatizado

Correlaciona `2` eventos `10023` en `30` segundos desde la misma IP.

Es nivel 11 y activa `firewall-drop` durante 24 horas. La severidad se mantiene separada de la política de correo.

**MITRE:** `T1083` y `T1552`.

## Whitelist

Las excepciones de reverse proxy se mantienen en CDB separadas por tipo de detección:

- `20024` consulta `etc/lists/orangebox-web-auth-proxies` y aplica solamente a `10025` (brute force web).
- `20026` consulta `etc/lists/orangebox-web-discovery-proxies` y aplica solamente a `10026` (reconocimiento de archivos sensibles).

Las listas son independientes porque el conjunto de proxies validado puede ser distinto para cada detección. Esto evita que una IP quede exceptuada de una categoría de alerta solo porque participa en otra.

Para agregar un reverse proxy nuevo, agregar su IP a la CDB correspondiente y reiniciar el Wazuh Manager. No se debe crear una regla nueva por cada proxy.

## Decisiones importantes

### Separar brute force de reconocimiento

Un `401` repetido contra `/login` no es lo mismo que probar `.env`, `.aws` o `wp-config.php`.

Separar ambos caminos permite aplicar una respuesta distinta y entender mejor qué estaba intentando hacer el origen.

### Incluir 404 en URLs sensibles

El objetivo es detectar el intento de descubrimiento, no solamente una descarga exitosa. Por eso `10023` trabaja sobre cualquier 4xx.

### Usar la misma IP como correlación

Las reglas de ráfaga usan `same_srcip`. Sin eso, varios clientes legítimos podrían terminar sumándose en una sola detección.

## Dependencias

- Regla nativa `31101` para HTTP 4xx.
- `same_srcip` para correlación por origen.
- Active Response `firewall-drop` para la respuesta asociada a `10026`.

Las rutas sensibles y las IP de reverse proxy deben revisarse cuando cambie la arquitectura web.

### Excepción para sondeos locales de Zabbix

Las reglas 20027, 20028 y 20029 suprimen las alertas de los chequeos de estado de Zabbix 7.4 cuando coinciden todas estas señales:

- origen local 127.0.0.1 o ::1;
- GET por HTTP/1.0 o HTTP/1.1 a un endpoint de estado cuya ruta contiene `status` (por ejemplo, `/nginx_status`, `/whm-server-status` o `/server-status.php`), o a la ruta dinámica de 24 caracteres seguida de `?auto`;
- User-Agent Zabbix 7.4.x;
- respuesta HTTP 4xx.

20027 controla respuestas 4xx distintas de 401/403 bajo 31101; 20028 controla 401/403 bajo 10024; y 20029 suprime la correlación 31151 si se produce para el mismo patrón. No se excluye localhost en general ni se exceptúan rutas web normales como `/wp-login.php` ni clientes externos.


## 10039 — Intento de acceso a credenciales de metadatos cloud

La regla 10039 es hija de la regla nativa 31115 (URL excesivamente larga) y exige además que el campo URL contenga el endpoint de metadatos de AWS `169.254.169.254/latest/meta-data/iam/security-credentials`.

- Nivel: 14.
- MITRE ATT&CK: T1190 (explotación de aplicación expuesta) y T1552.005 (credenciales de servicios cloud).
- Active Response: `firewall-drop` durante 24 horas, asociado explícitamente a la regla 10039 en `ossec.conf`.
- Alcance: no bloquea por una URL larga aislada; requiere la señal concreta del endpoint IAM.
- Notificación: el grupo `orangebox_immediate` hace que el correo se envíe sin esperar el buffer de 10 minutos.

La coincidencia indica un intento sospechoso, no demuestra por sí sola que la aplicación haya accedido al servicio de metadatos ni que se hayan obtenido credenciales. Validar el cuerpo HTTP y los registros de la aplicación si el evento ocurrió en producción.




## WordPress: abuso de REST Batch y sondeo de webshells

Estas reglas cubren dos patrones observados en el incidente de `www.example.invalid`. Se basan en la combinación de endpoint, método, código HTTP y repetición desde una misma IP; no contienen los IOC de IP del incidente.

### 10056 → 10057 — Abuso del endpoint REST Batch

- **Base silenciosa:** `10056` exige HTTP `400`, método `POST` y uno de los endpoints `/wp-json/batch/v1` o `/?rest_route=/batch/v1`.
- **Correlación:** `10057` requiere tres eventos de la regla base desde la misma IP en 180 segundos.
- **Respuesta:** nivel 14 y grupo `orangebox_web_auto_block`; reutiliza el `firewall-drop` local de 24 horas configurado en `ossec.conf`.
- **Mitigación de falsos positivos:** se excluyen las IP de reverse proxy que están en `orangebox-web-discovery-proxies`. No se bloquea por solicitudes aisladas, por `/wp-admin/admin-ajax.php`, ni por cualquier POST a WordPress.

El incidente incluyó varios POST fallidos al endpoint Batch desde una misma fuente. En los logs PHP-FPM también aparecieron errores SQL en consultas `wp_posts` con payloads `UNION SELECT` dentro de `serve_batch_request_v1`. Como esos errores PHP-FPM no incluyen una IP cliente fiable, la respuesta activa se dispara desde el access log Apache, que sí entrega `srcip`, usando la ruta/método/código y repetición. Es un indicador de intento de explotación, no prueba por sí solo de RCE.

### 10058 → 10059 — Enumeración de PHP bajo uploads

- **Base silenciosa:** `10058` exige HTTP `404`, método `GET` y una ruta `.php` bajo `/wp-content/uploads/`.
- **Correlación:** `10059` requiere tres URLs distintas desde la misma IP en 60 segundos.
- **Respuesta:** nivel 14 y grupo `orangebox_web_auto_block`; `firewall-drop` local por 24 horas.
- **Notificación:** el ID `10059` está en `NO_EMAIL_RULES`; no genera correo individual. La alerta se conserva en Wazuh y Active Response continúa funcionando.
- **Mitigación de falsos positivos:** se excluyen reverse proxies confiables. No se bloquea por un 404 genérico, por rutas PHP fuera de uploads ni por una única solicitud.

Esta detección captura la conducta observada de intentar localizar/verificar archivos PHP aleatorios en directorios de uploads (por ejemplo, rutas de plugins y temporales). No depende de los nombres aleatorios concretos vistos en los logs.

### Fuente de logs requerida

El grupo compartido `default` recopila `/var/log/httpd/*access_log` con `log_format=apache`, incluyendo archivos por virtual host como `/var/log/httpd/www.example.invalid-access_log`. No se requiere asignar un grupo `webserver` para habilitar estas detecciones. El perfil `cpanel` conserva sus fuentes específicas bajo `/etc/apache2/logs/access_log` y `/var/log/apache2/domlogs/`.

La respuesta activa depende de que Apache entregue la IP real del cliente en `srcip`. Si existe un reverse proxy delante del servidor, sus IP deben mantenerse en la CDB `orangebox-web-discovery-proxies`; de lo contrario, la regla excluirá ese origen o podría terminar bloqueando el proxy en vez del atacante.

## 10055 — URL larga con wrapper `unix:` y callback HTTP/OAST

La alerta observada en `site.example.invalid` coincide con la regla nativa `31115` por superar el límite de longitud. El payload no es una URL larga normal: contiene el esquema `unix:`, cientos de caracteres de relleno y un callback HTTP. Se incorpora el patrón de relleno repetido con `A` seguido de callback HTTP, como en `/?unix:AAAA...|http://www.example.com/`, además del patrón previo de payload largo con callback hacia `oast.online`.

La regla hija `10055` exige simultáneamente:

- regla padre nativa `31115`;
- parámetro `unix:` con al menos 256 caracteres de payload;
- para el relleno repetido con `A`, un callback HTTP/HTTPS con host válido; para el payload general, callback HTTP/HTTPS hacia `oast.online`;
- IP de origen fuera de la CDB de reverse proxies autorizados.

Tiene nivel 14 y pertenece al grupo `orangebox_web_auto_block`. Por lo tanto, reutiliza la respuesta activa ya definida en `ossec.conf`: `firewall-drop` local por 24 horas. También pertenece a `orangebox_immediate`, pero el integrador omite el correo individual para el ID `10055`. La regla nativa genérica `31115` conserva su comportamiento de notificación; la supresión no se aplica a ella. El patrón acepta el separador literal `|` del callback y la representación con escapes de colon/punto.

No se configura Active Response directamente sobre `31115`: esa regla nativa detecta cualquier URL excesivamente larga y hacerlo bloquearía solicitudes sin la señal de explotación observada. `10055` contiene el patrón específico `unix:` + payload largo + callback y permite mantener esa distinción.

La coincidencia identifica un intento de explotación/sondeo fuera de banda; no demuestra por sí sola que el servidor haya ejecutado el payload ni que el callback haya tenido éxito.
